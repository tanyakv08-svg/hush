\
// api/src/index.js
import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { createServer } from 'http';
import { Server as SocketIOServer } from 'socket.io';
import jwt from 'jsonwebtoken';
import { PrismaClient } from '@prisma/client';
import { z } from 'zod';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';

const prisma = new PrismaClient();
const app = express();
const httpServer = createServer(app);

const PORT = Number(process.env.PORT || 3001);
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const ORIGIN = process.env.ORIGIN || '*';
const INVITE_MASTER_KEY = process.env.INVITE_MASTER_KEY || 'change-me';

app.use(express.json({ limit: '1mb' }));
app.use(cors({
  origin: ORIGIN,
  credentials: false, // токен в localStorage для MVP
}));

// Serve the web UI (single origin with API + Socket.IO)
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(express.static(path.join(__dirname, '..', 'public')));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});


function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}

function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET);
}

function randomToken() {
  return crypto.randomBytes(16).toString('hex');
}

async function ensureDefaultRoom() {
  const existing = await prisma.room.findFirst({ where: { name: 'main' } });
  if (existing) return existing;
  return prisma.room.create({ data: { name: 'main' } });
}

// --- Health ---
app.get('/api/health', (req, res) => res.json({ ok: true, ts: Date.now() }));

// --- Create invite (protected by master key) ---
// POST /api/invites { maxUses?: number, ttlMinutes?: number, roomName?: string }
// Header: x-master-key: <INVITE_MASTER_KEY>
app.post('/api/invites', async (req, res) => {
  const key = req.header('x-master-key');
  if (!key || key !== INVITE_MASTER_KEY) {
    return res.status(401).json({ error: 'Unauthorized (missing/invalid x-master-key)' });
  }

  const bodySchema = z.object({
    maxUses: z.number().int().min(1).max(50).optional(),
    ttlMinutes: z.number().int().min(1).max(60 * 24 * 30).optional(),
    roomName: z.string().min(1).max(50).optional(),
  });

  const parsed = bodySchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const { maxUses = 1, ttlMinutes, roomName } = parsed.data;
  const room = roomName
    ? (await prisma.room.findFirst({ where: { name: roomName } })) ?? (await prisma.room.create({ data: { name: roomName } }))
    : await ensureDefaultRoom();

  const token = randomToken();
  const expiresAt = ttlMinutes ? new Date(Date.now() + ttlMinutes * 60_000) : null;

  const invite = await prisma.invite.create({
    data: {
      token,
      roomId: room.id,
      maxUses,
      expiresAt,
    }
  });

  res.json({
    token: invite.token,
    room: { id: room.id, name: room.name },
    maxUses: invite.maxUses,
    expiresAt: invite.expiresAt,
  });
});

// --- Join by invite ---
// POST /api/join { invite: string, name: string }
app.post('/api/join', async (req, res) => {
  const bodySchema = z.object({
    invite: z.string().min(6).max(128),
    name: z.string().min(1).max(24),
  });
  const parsed = bodySchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const { invite: token, name } = parsed.data;

  const inv = await prisma.invite.findUnique({ where: { token } });
  if (!inv || inv.revoked) return res.status(404).json({ error: 'Invite not found' });
  if (inv.expiresAt && inv.expiresAt.getTime() < Date.now()) return res.status(410).json({ error: 'Invite expired' });
  if (inv.uses >= inv.maxUses) return res.status(410).json({ error: 'Invite limit reached' });

  // Reserve a use
  await prisma.invite.update({
    where: { token },
    data: { uses: { increment: 1 } }
  });

  const user = await prisma.user.create({
    data: { name, roomId: inv.roomId }
  });

  const room = await prisma.room.findUnique({ where: { id: inv.roomId } });

  const accessToken = signToken({ uid: user.id, rid: inv.roomId, name: user.name });

  res.json({
    accessToken,
    user: { id: user.id, name: user.name },
    room: { id: room.id, name: room.name },
  });
});

// --- Get recent messages ---
// GET /api/rooms/:roomId/messages?limit=50
app.get('/api/rooms/:roomId/messages', async (req, res) => {
  const auth = req.header('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Missing Bearer token' });

  let payload;
  try { payload = verifyToken(token); }
  catch { return res.status(401).json({ error: 'Invalid token' }); }

  const roomId = req.params.roomId;
  if (payload.rid !== roomId) return res.status(403).json({ error: 'Forbidden' });

  const limit = Math.min(Number(req.query.limit || 50), 200);
  const rows = await prisma.message.findMany({
    where: { roomId },
    orderBy: { createdAt: 'asc' },
    take: limit,
    include: { user: true },
  });

  res.json(rows.map(m => ({
    id: m.id,
    text: m.text,
    ts: m.createdAt,
    user: { id: m.userId, name: m.user.name },
  })));
});

// ---------------- Socket.IO ----------------
const io = new SocketIOServer(httpServer, {
  cors: { origin: ORIGIN, methods: ['GET', 'POST'] }
});

io.use((socket, next) => {
  const token = socket.handshake.auth?.token || socket.handshake.query?.token;
  if (!token) return next(new Error('Missing token'));
  try {
    const payload = verifyToken(String(token));
    socket.data.user = payload;
    return next();
  } catch (e) {
    return next(new Error('Invalid token'));
  }
});

io.on('connection', async (socket) => {
  const { uid, rid, name } = socket.data.user;
  socket.join(rid);

  // presence info
  io.to(rid).emit('presence', { uid, name, ts: Date.now() });

  socket.on('send', async (data, ack) => {
    const schema = z.object({ text: z.string().min(1).max(2000) });
    const parsed = schema.safeParse(data);
    if (!parsed.success) {
      ack?.({ ok:false, error:'Bad message' });
      return;
    }

    const msg = await prisma.message.create({
      data: {
        roomId: rid,
        userId: uid,
        text: parsed.data.text,
      }
    });

    const payload = {
      id: msg.id,
      text: msg.text,
      ts: msg.createdAt,
      user: { id: uid, name },
    };

    io.to(rid).emit('msg', payload);
    ack?.({ ok:true, id: msg.id });
  });

  socket.on('disconnect', () => {
    io.to(rid).emit('presence', { uid, name, ts: Date.now(), left: true });
  });
});

httpServer.listen(PORT, async () => {
  await ensureDefaultRoom();
  console.log(`Hush API listening on :${PORT}`);
});

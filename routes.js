import { randomUUID } from "node:crypto";
import bcrypt from "bcrypt";
import express from "express";
import jwt from "jsonwebtoken";
import { requireAdmin, requireAuth, jwtSecret } from "./auth.js";
import { notes, revokedTokenIds, users } from "./memory.js";

const router = express.Router();

function publicUser(user) {
  return { id: user.id, email: user.email, role: user.role };
}

function canAccessNote(user, note) {
  return user.role === "admin" || note.createdBy === user.id;
}

router.post("/register", async (req, res) => {
  const email =
    typeof req.body?.email === "string"
      ? req.body.email.trim().toLowerCase()
      : "";
  const password =
    typeof req.body?.password === "string" ? req.body.password : "";

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: "Format email tidak valid." });
  }

  if (password.length < 8 || Buffer.byteLength(password, "utf8") > 72) {
    return res
      .status(400)
      .json({ message: "Password harus 8 sampai 72 karakter." });
  }

  if (users.some((user) => user.email === email)) {
    return res.status(409).json({ message: "Email sudah terdaftar." });
  }

  const user = {
    id: randomUUID(),
    email,
    passwordHash: await bcrypt.hash(password, 10),
    role: "user",
  };
  users.push(user);

  return res.status(201).json({ user: publicUser(user) });
});

router.post("/login", async (req, res) => {
  const email =
    typeof req.body?.email === "string"
      ? req.body.email.trim().toLowerCase()
      : "";
  const password =
    typeof req.body?.password === "string" ? req.body.password : "";
  const user = users.find((item) => item.email === email);

  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ message: "Email atau password salah." });
  }

  const token = jwt.sign({}, jwtSecret, {
    subject: user.id,
    expiresIn: "15m",
    jwtid: randomUUID(),
  });

  return res.json({ token });
});

router.post("/logout", requireAuth, (req, res) => {
  if (req.tokenId) {
    revokedTokenIds.add(req.tokenId);
  }
  return res.json({ message: "Logout berhasil." });
});

router.get("/admin/users", requireAuth, requireAdmin, (req, res) => {
  return res.json(users.map(publicUser));
});

router.get("/notes", requireAuth, (req, res) => {
  const visibleNotes =
    req.user.role === "admin"
      ? notes
      : notes.filter((item) => item.createdBy === req.user.id);
  return res.json(visibleNotes);
});

router.get("/notes/:id", requireAuth, (req, res) => {
  const note = notes.find((item) => item.id === req.params.id);
  if (!note) {
    return res.status(404).json({ message: "Catatan tidak ditemukan." });
  }

  if (!canAccessNote(req.user, note)) {
    return res
      .status(403)
      .json({ message: "Anda tidak memiliki akses ke catatan ini." });
  }

  return res.json(note);
});

router.post("/notes", requireAuth, (req, res) => {
  const { title, content } = req.body || {};
  if (typeof title !== "string" || typeof content !== "string") {
    return res
      .status(400)
      .json({ message: "title dan content harus berupa teks." });
  }

  const note = {
    id: randomUUID(),
    title,
    content,
    createdBy: req.user.id,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  notes.push(note);
  return res.status(201).json(note);
});

router.put("/notes/:id", requireAuth, (req, res) => {
  const note = notes.find((item) => item.id === req.params.id);
  if (!note) {
    return res.status(404).json({ message: "Catatan tidak ditemukan." });
  }

  if (!canAccessNote(req.user, note)) {
    return res
      .status(403)
      .json({ message: "Anda tidak memiliki akses ke catatan ini." });
  }

  const { title, content } = req.body || {};
  if (typeof title !== "string" || typeof content !== "string") {
    return res
      .status(400)
      .json({ message: "title dan content harus berupa teks." });
  }

  note.title = title;
  note.content = content;
  note.updatedAt = new Date().toISOString();
  return res.json(note);
});

router.delete("/notes/:id", requireAuth, (req, res) => {
  const noteIndex = notes.findIndex((item) => item.id === req.params.id);
  if (noteIndex === -1) {
    return res.status(404).json({ message: "Catatan tidak ditemukan." });
  }

  if (!canAccessNote(req.user, notes[noteIndex])) {
    return res
      .status(403)
      .json({ message: "Anda tidak memiliki akses ke catatan ini." });
  }

  notes.splice(noteIndex, 1);
  return res.status(204).end();
});

export default router;

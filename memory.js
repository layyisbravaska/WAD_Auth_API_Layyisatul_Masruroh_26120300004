import { randomUUID } from "node:crypto";
import bcrypt from "bcrypt";

export const users = [];
export const notes = [];
export const revokedTokenIds = new Set();

export async function seedAdmin() {
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
    throw new Error(
      "ADMIN_EMAIL dan ADMIN_PASSWORD belum diatur. Isi di berkas .env.",
    );
  }

  const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;

  if (!users.some((user) => user.email === email)) {
    users.push({
      id: randomUUID(),
      email,
      passwordHash: await bcrypt.hash(password, 10),
      role: "admin",
    });
  }
}

import { randomUUID } from "node:crypto";
import bcrypt from "bcrypt";

export const users = [];
export const notes = [];

export async function seedAdmin() {
  const email = (process.env.ADMIN_EMAIL || "admin@example.com").trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || "Admin123!";

  if (!users.some((user) => user.email === email)) {
    users.push({
      id: randomUUID(),
      email,
      passwordHash: await bcrypt.hash(password, 10),
      role: "admin",
    });
  }
}

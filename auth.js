import jwt from "jsonwebtoken";
import { users } from "./memory.js";

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET belum diatur. Isi di berkas .env.");
}

export const jwtSecret = process.env.JWT_SECRET;

export function requireAuth(req, res, next) {
  const authorization = req.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(\S+)$/i);

  if (!match) {
    return res.status(401).json({ message: "Token autentikasi diperlukan." });
  }

  try {
    const payload = jwt.verify(match[1], jwtSecret);
    const userId =
      typeof payload === "object" && payload !== null ? payload.sub : undefined;
    const user = users.find((item) => item.id === userId);

    if (!user) {
      return res.status(401).json({ message: "Token tidak valid." });
    }

    req.user = user;
    return next();
  } catch (error) {
    if (error instanceof jwt.JsonWebTokenError) {
      return res
        .status(401)
        .json({ message: "Token tidak valid atau kedaluwarsa." });
    }

    throw error;
  }
}

export function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Akses khusus admin." });
  }

  return next();
}

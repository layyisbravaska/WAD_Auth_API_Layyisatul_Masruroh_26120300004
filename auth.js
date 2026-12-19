import jwt from "jsonwebtoken";
import { users } from "./memory.js";

export const jwtSecret = process.env.JWT_SECRET || "development-only-change-me";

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
      return res.status(401).json({ message: "Token tidak valid atau kedaluwarsa." });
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

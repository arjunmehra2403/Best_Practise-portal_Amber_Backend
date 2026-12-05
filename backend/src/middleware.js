import jwt from "jsonwebtoken";
import { User, Audit } from "./models.js";
export const allowedOrigins = () =>
  (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
// Sirf ambergroupindia.com wale origins allow
export const originGuard = (req, res, next) => {
  const o = req.headers.origin;
  if (o && !allowedOrigins().includes(o))
    return res.status(403).json({ message: "Origin not allowed" });
  if (!o && req.method !== "GET" && process.env.NODE_ENV === "production")
    return res.status(403).json({ message: "Origin required" });
  next();
};
export const auth = async (req, res, next) => {
  try {
    const p = jwt.verify(req.cookies.token, process.env.JWT_SECRET);
    const u = await User.findById(p.id);
    if (!u || !u.active) throw new Error();
    req.user = u;
    next();
  } catch {
    res.status(401).json({ message: "Unauthorized" });
  }
};
export const admin = (req, res, next) =>
  req.user.role === "admin"
    ? next()
    : res.status(403).json({ message: "Forbidden" });
export const log = (req, action, target, meta) =>
  Audit.create({ actor: req.user?._id, action, target, meta, ip: req.ip });

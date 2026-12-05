import "dotenv/config";
import express from "express";
import helmet from "helmet";
import cors from "cors";
import compression from "compression";
import cookieParser from "cookie-parser";

import hpp from "hpp";
import morgan from "morgan";
import rateLimit from "express-rate-limit";
import mongoose from "mongoose";
import multer from "multer";
import routes from "./routes.js";
import { originGuard, allowedOrigins } from "./middleware.js";
for (const k of ["MONGO_URI", "JWT_SECRET", "ALLOWED_ORIGINS", "EMAIL_DOMAIN"])
  if (!process.env[k]) {
    console.error("Missing env " + k);
    process.exit(1);
  }
if (process.env.JWT_SECRET.length < 32) {
  console.error("JWT_SECRET too short");
  process.exit(1);
}
const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ crossOriginResourcePolicy: { policy: "same-site" } }));
app.use(
  cors({
    origin: (o, cb) =>
      !o || allowedOrigins().includes(o)
        ? cb(null, true)
        : cb(new Error("CORS blocked")),
    credentials: true,
  }),
);
app.use(originGuard);
app.use(rateLimit({ windowMs: 60000, limit: 200, standardHeaders: true }));
app.use(
  compression(),
  morgan("combined"),
  express.json({ limit: "100kb" }),
  cookieParser(),
  hpp(),
);
app.get("/health", (q, res) => res.json({ ok: true }));
app.use("/api", routes);
app.use((q, res) => res.status(404).json({ message: "Not found" }));
app.use((err, q, res, n) => {
  if (err instanceof multer.MulterError)
    return res
      .status(400)
      .json({
        message:
          err.code === "LIMIT_FILE_SIZE"
            ? "File must be under 10MB"
            : err.message,
      });
  if (/allowed|CORS/.test(err.message))
    return res.status(400).json({ message: err.message });
  console.error(err);
  res.status(500).json({ message: "Server error" });
});
await mongoose.connect(process.env.MONGO_URI);
app.listen(process.env.PORT || 5000, () => console.log("API up"));

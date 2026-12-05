import { Router } from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import path from "path";
import crypto from "crypto";
import fs from "fs";
import mongoose from "mongoose";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import { User, Practice, Audit, CATEGORIES, PLANTS } from "./models.js";
import { auth, admin, log } from "./middleware.js";

const r = Router();
const UP = path.resolve("uploads");
fs.mkdirSync(UP, { recursive: true });
const domainOk = (e) => e.endsWith("@" + process.env.EMAIL_DOMAIN);
const email = z
  .string()
  .email()
  .toLowerCase()
  .refine(domainOk, "Only company email allowed");
const pwd = z
  .string()
  .min(10)
  .regex(/[A-Z]/)
  .regex(/[a-z]/)
  .regex(/\d/)
  .regex(/[^A-Za-z0-9]/);
const parse = (schema, data, res) => {
  const p = schema.safeParse(data);
  if (!p.success) {
    res.status(400).json({ message: p.error.issues[0].message });
    return null;
  }
  return p.data;
};
const validId = (req, res, next) =>
  mongoose.isValidObjectId(req.params.id)
    ? next()
    : res.status(400).json({ message: "Bad id" });

const upload = multer({
  storage: multer.diskStorage({
    destination: UP,
    filename: (q, f, cb) =>
      cb(
        null,
        crypto.randomBytes(16).toString("hex") +
          path.extname(f.originalname).toLowerCase(),
      ),
  }),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  fileFilter: (q, f, cb) => {
    const ok = {
      ".pdf": ["application/pdf"],
      ".doc": ["application/msword"],
      ".docx": [
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      ],
    };
    const ext = path.extname(f.originalname).toLowerCase();
    ok[ext]?.includes(f.mimetype)
      ? cb(null, true)
      : cb(new Error("Only PDF/DOC/DOCX allowed"));
  },
});

// ---------- AUTH ----------
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 500,
  standardHeaders: true,
});
const cookieOpts = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  domain: process.env.COOKIE_DOMAIN || undefined,
  maxAge: 8 * 3600 * 1000,
});
r.post("/auth/login", loginLimiter, async (req, res) => {
  const d = parse(
    z.object({ email, password: z.string().min(1) }),
    req.body,
    res,
  );
  if (!d) return;
  const u = await User.findOne({ email: d.email }).select(
    "+password +failed +lockUntil",
  );
  const bad = () =>
    res.status(401).json({ message: "Invalid email or password" });
  if (!u || !u.active) return bad();
  if (u.lockUntil > new Date())
    return res.status(423).json({ message: "Account locked for 15 minutes" });
  if (!(await bcrypt.compare(d.password, u.password))) {
    u.failed += 1;
    if (u.failed >= 5) {
      u.lockUntil = new Date(Date.now() + 15 * 60000);
      u.failed = 0;
    }
    await u.save();
    return bad();
  }
  u.failed = 0;
  u.lockUntil = undefined;
  await u.save();
  res.cookie(
    "token",
    jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: "8h" }),
    cookieOpts(),
  );
  req.user = u;
  await log(req, "LOGIN", u.email);
  res.json({ id: u._id, name: u.name, email: u.email, role: u.role });
});
r.post("/auth/logout", (req, res) => {
  res.clearCookie("token", { ...cookieOpts(), maxAge: undefined });
  res.json({ ok: true });
});
r.get("/auth/me", auth, (req, res) =>
  res.json({
    id: req.user._id,
    name: req.user.name,
    email: req.user.email,
    role: req.user.role,
  }),
);

// ---------- USER (practices) ----------
const userOnly = (req, res, next) =>
  req.user.role === "user"
    ? next()
    : res.status(403).json({ message: "Only users can do this" });
r.post(
  "/practices",
  auth,
  userOnly,
  upload.single("file"),
  async (req, res) => {
    const d = parse(
      z.object({
        planName: z.string().min(2).max(120),
        bpName: z.string().min(2).max(160),
        category: z.enum(CATEGORIES),
        description: z.string().max(2000).optional(),
      }),
      req.body,
      res,
    );
    if (!d) {
      if (req.file) fs.unlink(req.file.path, () => {});
      return;
    }
    if (!req.file) return res.status(400).json({ message: "File required" });
    const p = await Practice.create({
      ...d,
      author: req.user._id,
      file: {
        storedName: req.file.filename,
        originalName: req.file.originalname,
        size: req.file.size,
        mime: req.file.mimetype,
      },
    });
    await log(req, "BP_SUBMITTED", d.bpName, { id: p._id });
    res.status(201).json(p);
  },
);
r.get("/practices/feed", auth, async (req, res) => {
  const page = Math.max(1, +req.query.page || 1),
    limit = 10;
  const list = await Practice.find({ status: "accepted" })
    .sort({ reviewedAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit)
    .populate("author", "name")
    .populate("adoptions.user", "name")
    .lean();
  res.json(
    list.map((p) => ({
      ...p,
      adopted: p.adoptions.some(
        (a) => String(a.user?._id) === String(req.user._id),
      ),
    })),
  );
});
r.get("/practices/mine", auth, async (req, res) =>
  res.json(
    await Practice.find({ author: req.user._id })
      .sort({ createdAt: -1 })
      .lean(),
  ),
);
r.post("/practices/:id/adopt", auth, userOnly, validId, async (req, res) => {
  const d = parse(
    z.object({
      plant: z.enum(PLANTS),
      targetDate: z.coerce.date().min(new Date(Date.now() - 864e5)),
      responsibility: z.string().min(2).max(120),
    }),
    req.body,
    res,
  );
  if (!d) return;
  const p = await Practice.findOne({ _id: req.params.id, status: "accepted" });
  if (!p) return res.status(404).json({ message: "Not found" });
  if (p.adoptions.some((a) => String(a.user) === String(req.user._id)))
    return res.status(409).json({ message: "Already adopted" });
  p.adoptions.push({ ...d, user: req.user._id });
  await p.save();
  await log(req, "BP_ADOPTED", p.bpName, d);
  res.json({ ok: true });
});
r.get("/practices/:id/file", auth, validId, async (req, res) => {
  const p = await Practice.findById(req.params.id);
  if (!p) return res.status(404).end();
  const own = String(p.author) === String(req.user._id);
  if (!(req.user.role === "admin" || own || p.status === "accepted"))
    return res.status(403).end();
  res.download(
    path.join(UP, path.basename(p.file.storedName)),
    p.file.originalName,
  );
});

// ---------- ADMIN ----------
r.use("/admin", auth, admin);
r.get("/admin/practices", async (req, res) => {
  const f = ["pending", "accepted", "rejected"].includes(req.query.status)
    ? { status: req.query.status }
    : {};
  res.json(
    await Practice.find(f)
      .sort({ createdAt: -1 })
      .populate("author", "name email")
      .populate("author", "name email")
      .populate("adoptions.user", "name email")
      .lean(),
  );
});
r.patch("/admin/practices/:id/review", validId, async (req, res) => {
  const d = parse(
    z
      .object({
        action: z.enum(["accept", "reject"]),
        reason: z.string().max(500).optional(),
      })
      .refine((x) => x.action === "accept" || x.reason?.trim(), {
        message: "Reject reason required",
      }),
    req.body,
    res,
  );
  if (!d) return;
  const p = await Practice.findById(req.params.id);
  if (!p) return res.status(404).json({ message: "Not found" });
  Object.assign(p, {
    status: d.action === "accept" ? "accepted" : "rejected",
    rejectReason: d.action === "reject" ? d.reason : undefined,
    reviewedBy: req.user._id,
    reviewedAt: new Date(),
  });
  await p.save();
  await log(
    req,
    d.action === "accept" ? "BP_ACCEPTED" : "BP_REJECTED",
    p.bpName,
    { reason: d.reason },
  );
  res.json(p);
});
r.get("/admin/users", async (q, res) =>
  res.json(await User.find().sort({ createdAt: -1 }).lean()),
);
r.post("/admin/users", async (req, res) => {
  const d = parse(
    z.object({
      name: z.string().min(2).max(80),
      email,
      password: pwd,
      role: z.enum(["user", "admin"]).default("user"),
    }),
    req.body,
    res,
  );
  if (!d) return;
  if (await User.exists({ email: d.email }))
    return res.status(409).json({ message: "Email already exists" });
  const u = await User.create({
    ...d,
    password: await bcrypt.hash(d.password, 12),
  });
  await log(req, "USER_CREATED", u.email);
  res.status(201).json({ id: u._id });
});
r.patch("/admin/users/:id", validId, async (req, res) => {
  const d = parse(
    z.object({ active: z.boolean().optional(), password: pwd.optional() }),
    req.body,
    res,
  );
  if (!d) return;
  if (String(req.params.id) === String(req.user._id) && d.active === false)
    return res.status(400).json({ message: "Cannot disable yourself" });
  const upd = {};
  if (d.active !== undefined) upd.active = d.active;
  if (d.password) upd.password = await bcrypt.hash(d.password, 12);
  const u = await User.findByIdAndUpdate(req.params.id, upd);
  if (!u) return res.status(404).json({ message: "Not found" });
  await log(
    req,
    d.password
      ? "USER_PASSWORD_RESET"
      : d.active
        ? "USER_ENABLED"
        : "USER_DISABLED",
    u.email,
  );
  res.json({ ok: true });
});
r.get("/admin/audit", async (req, res) =>
  res.json(
    await Audit.find()
      .sort({ createdAt: -1 })
      .limit(300)
      .populate("actor", "name email")
      .lean(),
  ),
);

// ---- Admin: kis kis user ne BP adopt ki ----
// Saare adopters ki list (har user ne kitni BP adopt ki, kin plants mein)
r.get("/admin/adopters", async (req, res) => {
  const list = await Practice.aggregate([
    { $unwind: "$adoptions" },
    {
      $group: {
        _id: "$adoptions.user",
        total: { $sum: 1 },
        plants: { $addToSet: "$adoptions.plant" },
        lastAt: { $max: "$adoptions.at" },
      },
    },
    {
      $lookup: {
        from: "users",
        localField: "_id",
        foreignField: "_id",
        as: "u",
      },
    },
    { $unwind: "$u" },
    {
      $project: {
        name: "$u.name",
        email: "$u.email",
        total: 1,
        plants: 1,
        lastAt: 1,
      },
    },
    { $sort: { lastAt: -1 } },
  ]);
  res.json(list);
});

// Saari adoptions, filter + pagination ke saath
// /admin/adoptions?user=<userId>&practice=<bpId>&plant=DDN4&page=1&limit=20
r.get("/admin/adoptions", async (req, res) => {
  const idOk = (v) => !v || mongoose.isValidObjectId(v);
  const q = parse(
    z.object({
      user: z.string().optional().refine(idOk, "Bad user id"),
      practice: z.string().optional().refine(idOk, "Bad practice id"),
      plant: z.enum(PLANTS).optional(),
      page: z.coerce.number().int().min(1).default(1),
      limit: z.coerce.number().int().min(1).max(100).default(20),
    }),
    req.query,
    res,
  );
  if (!q) return;
  const oid = (v) => new mongoose.Types.ObjectId(v);

  const [out] = await Practice.aggregate([
    { $match: q.practice ? { _id: oid(q.practice) } : {} },
    { $unwind: "$adoptions" },
    {
      $match: {
        ...(q.user && { "adoptions.user": oid(q.user) }),
        ...(q.plant && { "adoptions.plant": q.plant }),
      },
    },
    { $sort: { "adoptions.at": -1 } },
    {
      $facet: {
        items: [
          { $skip: (q.page - 1) * q.limit },
          { $limit: q.limit },
          {
            $lookup: {
              from: "users",
              localField: "adoptions.user",
              foreignField: "_id",
              as: "adopter",
            },
          },
          { $unwind: { path: "$adopter", preserveNullAndEmptyArrays: true } },
          {
            $lookup: {
              from: "users",
              localField: "author",
              foreignField: "_id",
              as: "authorDoc",
            },
          },
          { $unwind: { path: "$authorDoc", preserveNullAndEmptyArrays: true } },
          {
            $project: {
              _id: 0,
              practiceId: "$_id",
              bpName: 1,
              planName: 1,
              category: 1,
              author: "$authorDoc.name",
              user: {
                _id: "$adopter._id",
                name: "$adopter.name",
                email: "$adopter.email",
              },
              plant: "$adoptions.plant",
              targetDate: "$adoptions.targetDate",
              responsibility: "$adoptions.responsibility",
              adoptedAt: "$adoptions.at",
            },
          },
        ],
        total: [{ $count: "n" }],
      },
    },
  ]);

  const total = out.total[0]?.n || 0;
  res.json({
    items: out.items,
    total,
    page: q.page,
    pages: Math.ceil(total / q.limit),
  });
});

r.get("/practices/:id", auth, validId, async (req, res) => {
  const p = await Practice.findById(req.params.id)
    .populate("author", "name")
    .populate(
      "adoptions.user",
      req.user.role === "admin" ? "name email" : "name",
    )
    .lean();
  if (!p) return res.status(404).json({ message: "Not found" });
  const own = String(p.author?._id) === String(req.user._id);
  if (!(req.user.role === "admin" || own || p.status === "accepted"))
    return res.status(404).json({ message: "Not found" });
  p.adopted = p.adoptions.some(
    (a) => String(a.user?._id) === String(req.user._id),
  );
  res.json(p);
});
export default r;

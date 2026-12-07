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

import {
  User,
  Practice,
  PracticeHistory,
  CATEGORIES,
  PLANTS,
} from "./models.js";

import { auth, admin } from "./middleware.js";

const r = Router();

const UP = path.resolve("uploads");

fs.mkdirSync(UP, { recursive: true });

// ---------------- HELPERS ----------------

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
    res.status(400).json({
      message: p.error.issues[0].message,
    });

    return null;
  }

  return p.data;
};

const validId = (req, res, next) =>
  mongoose.isValidObjectId(req.params.id)
    ? next()
    : res.status(400).json({
        message: "Bad id",
      });

// ---------------- HISTORY HELPERS ----------------

// Create a safe snapshot of a user.
// This snapshot does not depend on the User collection later.

const userSnapshot = (user) => {
  if (!user) return null;

  return {
    id: String(user._id || user.id),
    name: user.name,
    email: user.email,
    role: user.role,
  };
};

// Create a complete snapshot of a practice.

const practiceSnapshot = (practice) => {
  if (!practice) return null;

  return {
    id: String(practice._id),

    author: String(practice.author),

    planName: practice.planName,

    bpName: practice.bpName,

    category: practice.category,

    description: practice.description,

    status: practice.status,

    rejectReason: practice.rejectReason || null,

    file: practice.file
      ? {
          storedName: practice.file.storedName,
          originalName: practice.file.originalName,
          size: practice.file.size,
          mime: practice.file.mime,
        }
      : null,

    createdAt: practice.createdAt,

    updatedAt: practice.updatedAt,

    reviewedAt: practice.reviewedAt || null,

    reviewedBy: practice.reviewedBy ? String(practice.reviewedBy) : null,

    adoptions: (practice.adoptions || []).map((a) => ({
      userId: String(a.user),
      plant: a.plant,
      targetDate: a.targetDate,
      responsibility: a.responsibility,
      adoptedAt: a.at,
    })),
  };
};

// Save one permanent history event.

const savePracticeHistory = async ({
  practice,
  user,
  actor,
  eventType,
  details = {},
  session,
}) => {
  if (!user?._id && !user?.id) {
    throw new Error("History user information is required");
  }

  const record = {
    practiceId: practice?._id || null,

    userId: user._id || user.id,

    eventType,

    eventAt: new Date(),

    userSnapshot: userSnapshot(user),

    actorSnapshot: userSnapshot(actor),

    practiceSnapshot: practiceSnapshot(practice),

    details,
  };

  if (session) {
    return PracticeHistory.create([record], { session });
  }

  return PracticeHistory.create(record);
};

// ---------------- FILE UPLOAD ----------------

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

  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 1,
  },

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

// ==================================================
// AUTH
// ==================================================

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

// ---------------- LOGIN ----------------

r.post("/auth/login", loginLimiter, async (req, res) => {
  const d = parse(
    z.object({
      email,
      password: z.string().min(1),
    }),
    req.body,
    res,
  );

  if (!d) return;

  const u = await User.findOne({
    email: d.email,
  }).select("+password +failed +lockUntil");

  const bad = () =>
    res.status(401).json({
      message: "Invalid email or password",
    });

  if (!u || !u.active) return bad();

  if (u.lockUntil > new Date()) {
    return res.status(423).json({
      message: "Account locked for 15 minutes",
    });
  }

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

  res.json({
    id: u._id,
    name: u.name,
    email: u.email,
    role: u.role,
  });
});

// ---------------- LOGOUT ----------------

r.post("/auth/logout", (req, res) => {
  res.clearCookie("token", {
    ...cookieOpts(),
    maxAge: undefined,
  });

  res.json({ ok: true });
});

// ---------------- CURRENT USER ----------------

r.get("/auth/me", auth, (req, res) =>
  res.json({
    id: req.user._id,
    name: req.user.name,
    email: req.user.email,
    role: req.user.role,
  }),
);

// ==================================================
// USER PRACTICES
// ==================================================

const userOnly = (req, res, next) =>
  req.user.role === "user"
    ? next()
    : res.status(403).json({
        message: "Only users can do this",
      });

// ---------------- SUBMIT PRACTICE ----------------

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

    if (!req.file) {
      return res.status(400).json({
        message: "File required",
      });
    }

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

    await savePracticeHistory({
      practice: p,
      user: req.user,
      actor: req.user,
      eventType: "BP_SUBMITTED",
      details: {
        submittedAt: p.createdAt,
        fileName: p.file.originalName,
      },
    });

    res.status(201).json(p);
  },
);

// ---------------- ACCEPTED PRACTICE FEED ----------------

r.get("/practices/feed", auth, async (req, res) => {
  const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);

  const limit = Math.min(
    50,
    Math.max(1, Number.parseInt(req.query.limit, 10) || 10),
  );

  const filter = {
    status: "accepted",
  };

  const [totalItems, items] = await Promise.all([
    Practice.countDocuments(filter),

    Practice.find(filter)
      .sort({ reviewedAt: -1, _id: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("author", "name")
      .populate("adoptions.user", "name")
      .lean(),
  ]);

  const totalPages = Math.ceil(totalItems / limit);

  const data = items.map((p) => ({
    ...p,

    adopted: (p.adoptions || []).some(
      (a) => String(a.user?._id) === String(req.user._id),
    ),
  }));

  return res.status(200).json({
    items: data,

    pagination: {
      currentPage: page,
      limit,
      totalItems,
      totalPages,
      hasNextPage: page < totalPages,
      hasPrevPage: page > 1,
    },
  });
});

// ---------------- MY PRACTICES ----------------

r.get("/practices/mine", auth, async (req, res) =>
  res.json(
    await Practice.find({
      author: req.user._id,
    })
      .sort({ createdAt: -1 })
      .lean(),
  ),
);

// ---------------- MY APPROVED PRACTICES (paginated) ----------------
r.get("/practices/mine/approved", auth, userOnly, async (req, res) => {
  const q = parse(
    z.object({
      page: z.coerce.number().int().min(1).default(1),
      limit: z.coerce.number().int().min(1).max(50).default(9),
      category: z.enum(CATEGORIES).optional(),
      q: z.string().trim().max(100).optional(),
    }),
    req.query,
    res,
  );
  if (!q) return;

  const base = { author: req.user._id, status: "accepted" };
  const filter = { ...base };
  if (q.category) filter.category = q.category;
  if (q.q) {
    const rx = new RegExp(q.q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
    filter.$or = [{ bpName: rx }, { planName: rx }];
  }

  const [totalItems, docs, statsAgg] = await Promise.all([
    Practice.countDocuments(filter),

    Practice.find(filter)
      .sort({ reviewedAt: -1, _id: -1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .select(
        "bpName planName category description status reviewedAt createdAt file.originalName file.size adoptions.plant",
      )
      .lean(),

    // Overall stats (filters se independent)
    Practice.aggregate([
      { $match: base },
      {
        $group: {
          _id: null,
          total: { $sum: 1 },
          implementations: { $sum: { $size: { $ifNull: ["$adoptions", []] } } },
          plants: { $push: "$adoptions.plant" },
        },
      },
    ]),
  ]);

  const items = docs.map(({ adoptions = [], ...p }) => ({
    ...p,
    adoptionCount: adoptions.length,
    plants: [...new Set(adoptions.map((a) => a.plant))],
  }));

  const s = statsAgg[0];
  const totalPages = Math.ceil(totalItems / q.limit);

  res.json({
    items,
    stats: {
      total: s?.total || 0,
      implementations: s?.implementations || 0,
      plants: [...new Set((s?.plants || []).flat())],
    },
    pagination: {
      currentPage: q.page,
      limit: q.limit,
      totalItems,
      totalPages,
      hasNextPage: q.page < totalPages,
      hasPrevPage: q.page > 1,
    },
  });
});

// ---------------- ADOPT PRACTICE ----------------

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

  const p = await Practice.findOne({
    _id: req.params.id,
    status: "accepted",
  });

  if (!p) {
    return res.status(404).json({
      message: "Not found",
    });
  }

  if (p.adoptions.some((a) => String(a.user) === String(req.user._id))) {
    return res.status(409).json({
      message: "Already adopted",
    });
  }

  p.adoptions.push({
    ...d,
    user: req.user._id,
  });

  await p.save();

  // Permanent adoption history

  await savePracticeHistory({
    practice: p,
    user: req.user,
    actor: req.user,
    eventType: "BP_ADOPTED",
    details: {
      plant: d.plant,
      targetDate: d.targetDate,
      responsibility: d.responsibility,
      adoptedAt: new Date(),
    },
  });

  res.json({ ok: true });
});

// ---------------- PRACTICE FILE DOWNLOAD ----------------

r.get("/practices/:id/file", auth, validId, async (req, res) => {
  try {
    const p = await Practice.findById(req.params.id);

    if (!p) {
      return res.status(404).json({
        message: "Practice not found",
      });
    }

    if (String(p.author) === String(req.user._id)) {
      return res.status(403).json({
        message: "You cannot adopt your own best practice",
      });
    }

    const own = String(p.author) === String(req.user._id);

    if (!(req.user.role === "admin" || own || p.status === "accepted")) {
      return res.status(403).json({
        message: "Access denied",
      });
    }

    if (!p.file?.storedName) {
      return res.status(404).json({
        message: "File information not found in database",
      });
    }

    const filePath = path.join(UP, path.basename(p.file.storedName));

    if (!fs.existsSync(filePath)) {
      return res.status(404).json({
        message: "File not found on server",
      });
    }

    return res.download(filePath, p.file.originalName || "practice-file");
  } catch (error) {
    console.error("File download error:", error);

    return res.status(500).json({
      message: "Unable to download file",
    });
  }
});

// ==================================================
// ADMIN
// ==================================================

r.use("/admin", auth, admin);

// ---------------- ADMIN PRACTICES (PRODUCTION PAGINATION) ----------------

r.get("/admin/practices", async (req, res) => {
  const q = parse(
    z.object({
      status: z.enum(["pending", "accepted", "rejected"]).optional(),
      category: z.enum(CATEGORIES).optional(),
      search: z.preprocess(
        (value) => (typeof value === "string" ? value.trim() : undefined),
        z.string().max(100).optional(),
      ),
      page: z.coerce.number().int().min(1).default(1),
      limit: z.coerce.number().int().min(1).max(100).default(10),
    }),
    req.query,
    res,
  );

  if (!q) return;

  try {
    const filter = {};

    if (q.status) filter.status = q.status;
    if (q.category) filter.category = q.category;

    if (q.search) {
      const rx = new RegExp(
        q.search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
        "i",
      );

      const matchingUsers = await User.find({
        $or: [{ name: rx }, { email: rx }],
      })
        .select("_id")
        .lean();

      filter.$or = [
        { bpName: rx },
        { planName: rx },
        { author: { $in: matchingUsers.map((u) => u._id) } },
      ];
    }

    const skip = (q.page - 1) * q.limit;

    const [totalItems, items, statusStats] = await Promise.all([
      Practice.countDocuments(filter),

      Practice.find(filter)
        .select(
          "bpName planName category description status rejectReason author file adoptions createdAt updatedAt reviewedAt reviewedBy",
        )
        .sort({ createdAt: -1, _id: -1 })
        .skip(skip)
        .limit(q.limit)
        .populate("author", "name email")
        .populate("adoptions.user", "name email")
        .populate("reviewedBy", "name")
        .lean(),

      Practice.aggregate([
        {
          $group: {
            _id: "$status",
            count: { $sum: 1 },
          },
        },
      ]),
    ]);

    const totalPages = Math.ceil(totalItems / q.limit);

    const stats = {
      total: 0,
      pending: 0,
      accepted: 0,
      rejected: 0,
    };

    statusStats.forEach(({ _id, count }) => {
      if (Object.hasOwn(stats, _id)) {
        stats[_id] = count;
      }
    });

    stats.total = stats.pending + stats.accepted + stats.rejected;

    return res.status(200).json({
      success: true,
      items,
      stats,

      pagination: {
        currentPage: q.page,
        limit: q.limit,
        totalItems,
        totalPages,
        hasNextPage: q.page < totalPages,
        hasPrevPage: q.page > 1,
      },
    });
  } catch (error) {
    console.error("Admin practices error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to fetch best practices",
    });
  }
});

// ---------------- REVIEW PRACTICE ----------------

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

  if (!p) {
    return res.status(404).json({
      message: "Not found",
    });
  }

  Object.assign(p, {
    status: d.action === "accept" ? "accepted" : "rejected",

    rejectReason: d.action === "reject" ? d.reason : undefined,

    reviewedBy: req.user._id,

    reviewedAt: new Date(),
  });

  await p.save();

  // Find original author.
  // If author has already been deleted, recover snapshot
  // from permanent submission history.

  const author = await User.findById(p.author);

  let historyOwner = author;

  if (!historyOwner) {
    const originalSubmission = await PracticeHistory.findOne({
      practiceId: p._id,
      eventType: "BP_SUBMITTED",
    }).sort({ eventAt: 1 });

    if (originalSubmission?.userSnapshot) {
      historyOwner = {
        _id: p.author,
        ...originalSubmission.userSnapshot,
      };
    }
  }

  if (!historyOwner) {
    return res.status(500).json({
      message: "Original practice owner history not found",
    });
  }

  await savePracticeHistory({
    practice: p,
    user: historyOwner,
    actor: req.user,

    eventType: d.action === "accept" ? "BP_ACCEPTED" : "BP_REJECTED",

    details: {
      status: p.status,
      reason: d.reason || null,
      reviewedAt: p.reviewedAt,
      reviewedBy: userSnapshot(req.user),
    },
  });

  res.json(p);
});

// ---------------- ADMIN USERS ----------------

r.get("/admin/users", async (q, res) =>
  res.json(await User.find().sort({ createdAt: -1 }).lean()),
);

// ---------------- CREATE USER ----------------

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

  if (await User.exists({ email: d.email })) {
    return res.status(409).json({
      message: "Email already exists",
    });
  }

  const u = await User.create({
    ...d,
    password: await bcrypt.hash(d.password, 12),
  });

  res.status(201).json({
    id: u._id,
  });
});

// ---------------- UPDATE USER ----------------

r.patch("/admin/users/:id", validId, async (req, res) => {
  const d = parse(
    z.object({
      active: z.boolean().optional(),

      password: pwd.optional(),
    }),
    req.body,
    res,
  );

  if (!d) return;

  if (String(req.params.id) === String(req.user._id) && d.active === false) {
    return res.status(400).json({
      message: "Cannot disable yourself",
    });
  }

  const upd = {};

  if (d.active !== undefined) {
    upd.active = d.active;
  }

  if (d.password) {
    upd.password = await bcrypt.hash(d.password, 12);
  }

  const u = await User.findByIdAndUpdate(req.params.id, upd);

  if (!u) {
    return res.status(404).json({
      message: "Not found",
    });
  }

  res.json({ ok: true });
});

// ==================================================
// PERMANENT USER DELETION
// ==================================================

r.delete("/admin/users/:id", validId, async (req, res) => {
  // Admin cannot delete their own account
  if (String(req.params.id) === String(req.user._id)) {
    return res.status(400).json({
      message: "You cannot delete your own account",
    });
  }

  const session = await mongoose.startSession();

  try {
    let deletedUserSnapshot = null;
    let affectedPractices = 0;

    await session.withTransaction(async () => {
      // Find user inside transaction
      const user = await User.findById(req.params.id).session(session);

      if (!user) {
        const error = new Error("User not found");
        error.status = 404;
        throw error;
      }

      // Optional safeguard: don't delete the last active admin
      if (user.role === "admin" && user.active) {
        const activeAdminCount = await User.countDocuments({
          role: "admin",
          active: true,
        }).session(session);

        if (activeAdminCount <= 1) {
          const error = new Error(
            "Cannot delete the last active admin account",
          );
          error.status = 400;
          throw error;
        }
      }

      // Preserve deleted user's information
      deletedUserSnapshot = userSnapshot(user);

      // Find practices submitted OR adopted by this user
      const practices = await Practice.find({
        $or: [{ author: user._id }, { "adoptions.user": user._id }],
      }).session(session);

      const deletedAt = new Date();

      // Create permanent deletion history records
      const historyRecords = practices.map((practice) => {
        const isAuthor =
          String(practice.author?._id || practice.author) === String(user._id);

        const userAdoptions = (practice.adoptions || [])
          .filter((a) => String(a.user?._id || a.user) === String(user._id))
          .map((a) => ({
            plant: a.plant,
            targetDate: a.targetDate,
            responsibility: a.responsibility,
            adoptedAt: a.at,
          }));

        return {
          practiceId: practice._id,
          userId: user._id,
          eventType: "USER_DELETED",
          eventAt: deletedAt,

          userSnapshot: deletedUserSnapshot,
          actorSnapshot: userSnapshot(req.user),
          practiceSnapshot: practiceSnapshot(practice),

          details: {
            deletedAt,
            deletedBy: userSnapshot(req.user),

            relationship: {
              submittedByUser: isAuthor,
              adoptedByUser: userAdoptions.length > 0,
            },

            adoptions: userAdoptions,
          },
        };
      });

      // Save history even if user has no related practices
      if (historyRecords.length > 0) {
        await PracticeHistory.insertMany(historyRecords, {
          session,
        });
      } else {
        await PracticeHistory.create(
          [
            {
              practiceId: null,
              userId: user._id,
              eventType: "USER_DELETED",
              eventAt: deletedAt,

              userSnapshot: deletedUserSnapshot,
              actorSnapshot: userSnapshot(req.user),
              practiceSnapshot: null,

              details: {
                deletedAt,
                deletedBy: userSnapshot(req.user),

                relationship: {
                  submittedByUser: false,
                  adoptedByUser: false,
                },

                adoptions: [],
              },
            },
          ],
          { session },
        );
      }

      // Delete ONLY the user document
      const result = await User.deleteOne({ _id: user._id }, { session });

      if (result.deletedCount !== 1) {
        throw new Error("User deletion failed");
      }

      affectedPractices = practices.length;
    });

    return res.status(200).json({
      success: true,
      message: "User deleted successfully. Permanent history preserved.",

      deletedUser: deletedUserSnapshot,
      affectedPractices,
    });
  } catch (error) {
    console.error("User deletion error:", error);

    return res.status(error.status || 500).json({
      success: false,
      message: error.status ? error.message : "Unable to delete user",
    });
  } finally {
    await session.endSession();
  }
});

// ==================================================
// ADMIN: ADOPTERS
// ==================================================

r.get("/admin/adopters", async (req, res) => {
  const list = await Practice.aggregate([
    { $unwind: "$adoptions" },

    {
      $group: {
        _id: "$adoptions.user",

        total: { $sum: 1 },

        plants: {
          $addToSet: "$adoptions.plant",
        },

        lastAt: {
          $max: "$adoptions.at",
        },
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

// ==================================================
// ADMIN: ALL ADOPTIONS
// ==================================================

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
    {
      $match: q.practice ? { _id: oid(q.practice) } : {},
    },

    { $unwind: "$adoptions" },

    {
      $match: {
        ...(q.user && {
          "adoptions.user": oid(q.user),
        }),

        ...(q.plant && {
          "adoptions.plant": q.plant,
        }),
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

          {
            $unwind: {
              path: "$adopter",
              preserveNullAndEmptyArrays: true,
            },
          },

          {
            $lookup: {
              from: "users",
              localField: "author",
              foreignField: "_id",
              as: "authorDoc",
            },
          },

          {
            $unwind: {
              path: "$authorDoc",
              preserveNullAndEmptyArrays: true,
            },
          },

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

// ==================================================
// ADMIN: PERMANENT HISTORY
// ==================================================

r.get("/admin/history", async (req, res) => {
  const idOk = (v) => !v || mongoose.isValidObjectId(v);

  const q = parse(
    z.object({
      user: z.string().optional().refine(idOk, "Bad user id"),

      practice: z.string().optional().refine(idOk, "Bad practice id"),

      eventType: z
        .enum([
          "BP_SUBMITTED",
          "BP_ADOPTED",
          "BP_ACCEPTED",
          "BP_REJECTED",
          "USER_DELETED",
        ])
        .optional(),

      page: z.coerce.number().int().min(1).default(1),

      limit: z.coerce.number().int().min(1).max(100).default(20),
    }),
    req.query,
    res,
  );

  if (!q) return;

  const filter = {
    ...(q.user && {
      userId: new mongoose.Types.ObjectId(q.user),
    }),

    ...(q.practice && {
      practiceId: new mongoose.Types.ObjectId(q.practice),
    }),

    ...(q.eventType && {
      eventType: q.eventType,
    }),
  };

  const [totalItems, items] = await Promise.all([
    PracticeHistory.countDocuments(filter),

    PracticeHistory.find(filter)
      .sort({ eventAt: -1, _id: -1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .lean(),
  ]);

  const totalPages = Math.ceil(totalItems / q.limit);

  return res.json({
    items,

    pagination: {
      currentPage: q.page,

      limit: q.limit,

      totalItems,

      totalPages,

      hasNextPage: q.page < totalPages,

      hasPrevPage: q.page > 1,
    },
  });
});

// ==================================================
// PRACTICE DETAILS
// ==================================================

r.get("/practices/:id", auth, validId, async (req, res) => {
  const p = await Practice.findById(req.params.id)
    .populate("author", "name")
    .populate(
      "adoptions.user",
      req.user.role === "admin" ? "name email" : "name",
    )
    .lean();

  if (!p) {
    return res.status(404).json({
      message: "Not found",
    });
  }

  const own = String(p.author?._id) === String(req.user._id);

  if (!(req.user.role === "admin" || own || p.status === "accepted")) {
    return res.status(404).json({
      message: "Not found",
    });
  }

  p.adopted = p.adoptions.some(
    (a) => String(a.user?._id) === String(req.user._id),
  );

  res.json(p);
});

export default r;

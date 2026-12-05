import mongoose from "mongoose";

const { Schema } = mongoose;

export const CATEGORIES = [
  "Productivity Improvement",
  "Quality Improvement",
  "NVA Reduction",
  "Others",
];

export const PLANTS = ["DDN4", "DDN5", "DDN6"];

// ---------------- USER MODEL ----------------

export const User = mongoose.model(
  "User",
  new Schema(
    {
      name: {
        type: String,
        required: true,
        trim: true,
      },

      email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true,
      },

      password: {
        type: String,
        required: true,
        select: false,
      },

      role: {
        type: String,
        enum: ["admin", "user"],
        default: "user",
      },

      active: {
        type: Boolean,
        default: true,
      },

      failed: {
        type: Number,
        default: 0,
        select: false,
      },

      lockUntil: {
        type: Date,
        select: false,
      },
    },
    { timestamps: true },
  ),
);

// ---------------- ADOPTION SCHEMA ----------------

const adoption = new Schema(
  {
    user: {
      type: Schema.Types.ObjectId,
      ref: "User",
    },

    plant: {
      type: String,
      enum: PLANTS,
    },

    targetDate: Date,

    responsibility: String,

    at: {
      type: Date,
      default: Date.now,
    },
  },
  { _id: false },
);

// ---------------- PRACTICE MODEL ----------------

export const Practice = mongoose.model(
  "Practice",
  new Schema(
    {
      author: {
        type: Schema.Types.ObjectId,
        ref: "User",
        required: true,
        index: true,
      },

      planName: {
        type: String,
        required: true,
      },

      bpName: {
        type: String,
        required: true,
      },

      category: {
        type: String,
        enum: CATEGORIES,
        required: true,
      },

      description: {
        type: String,
        default: "",
      },

      file: {
        storedName: String,
        originalName: String,
        size: Number,
        mime: String,
      },

      status: {
        type: String,
        enum: ["pending", "accepted", "rejected"],
        default: "pending",
        index: true,
      },

      rejectReason: String,

      reviewedBy: {
        type: Schema.Types.ObjectId,
        ref: "User",
      },

      reviewedAt: Date,

      adoptions: [adoption],
    },
    { timestamps: true },
  ),
);

// ---------------- AUDIT MODEL ----------------

const auditSchema = new Schema(
  {
    actor: {
      type: Schema.Types.ObjectId,
      ref: "User",
    },

    action: String,

    target: String,

    meta: Object,

    ip: String,
  },
  { timestamps: true },
);

// Existing audit history automatically deletes after 30 days

auditSchema.index(
  { createdAt: 1 },
  {
    expireAfterSeconds: 30 * 24 * 60 * 60,
    name: "audit_ttl_30_days",
  },
);

export const Audit = mongoose.model("Audit", auditSchema);

// ---------------- PERMANENT PRACTICE HISTORY ----------------

const practiceHistorySchema = new Schema(
  {
    // Original Practice ID.
    // No populate reference required.

    practiceId: {
      type: Schema.Types.ObjectId,
      default: null,
      index: true,
    },

    // Original User ID.
    // User deletion will not delete this snapshot.

    userId: {
      type: Schema.Types.ObjectId,
      required: true,
      index: true,
    },

    // Event type

    eventType: {
      type: String,
      enum: [
        "BP_SUBMITTED",
        "BP_ADOPTED",
        "BP_ACCEPTED",
        "BP_REJECTED",
        "USER_DELETED",
      ],
      required: true,
      index: true,
    },

    // Exact event date and time

    eventAt: {
      type: Date,
      default: Date.now,
      required: true,
      index: true,
    },

    // User information at the time of event

    userSnapshot: {
      type: Schema.Types.Mixed,
      required: true,
    },

    // Admin or user who performed the action

    actorSnapshot: {
      type: Schema.Types.Mixed,
      default: null,
    },

    // Complete practice information snapshot

    practiceSnapshot: {
      type: Schema.Types.Mixed,
      default: null,
    },

    // Additional event-specific information

    details: {
      type: Schema.Types.Mixed,
      default: {},
    },
  },
  {
    timestamps: true,
  },
);

// History indexes

practiceHistorySchema.index({
  userId: 1,
  eventAt: -1,
});

practiceHistorySchema.index({
  practiceId: 1,
  eventAt: -1,
});

practiceHistorySchema.index({
  eventType: 1,
  eventAt: -1,
});

// IMPORTANT:
// Do not add a TTL index to PracticeHistory.
// These records must remain permanently.

export const PracticeHistory = mongoose.model(
  "PracticeHistory",
  practiceHistorySchema,
);

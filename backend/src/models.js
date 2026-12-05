import mongoose from "mongoose";
const { Schema } = mongoose;
export const CATEGORIES = [
  "Productivity Improvement",
  "Quality Improvement",
  "NVA Reduction",
  "Others",
];
export const PLANTS = ["DDN4", "DDN5", "DDN6"];
export const User = mongoose.model(
  "User",
  new Schema(
    {
      name: { type: String, required: true, trim: true },
      email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true,
      },
      password: { type: String, required: true, select: false },
      role: { type: String, enum: ["admin", "user"], default: "user" },
      active: { type: Boolean, default: true },
      failed: { type: Number, default: 0, select: false },
      lockUntil: { type: Date, select: false },
    },
    { timestamps: true },
  ),
);
const adoption = new Schema(
  {
    user: { type: Schema.Types.ObjectId, ref: "User" },
    plant: { type: String, enum: PLANTS },
    targetDate: Date,
    responsibility: String,
    at: { type: Date, default: Date.now },
  },
  { _id: false },
);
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
      planName: { type: String, required: true },
      bpName: { type: String, required: true },
      category: { type: String, enum: CATEGORIES, required: true },
      description: { type: String, default: "" },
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
      reviewedBy: { type: Schema.Types.ObjectId, ref: "User" },
      reviewedAt: Date,
      adoptions: [adoption],
    },
    { timestamps: true },
  ),
);

const auditSchema = new Schema(
  {
    actor: { type: Schema.Types.ObjectId, ref: "User" },
    action: String,
    target: String,
    meta: Object,
    ip: String,
  },
  { timestamps: true },
);

// Automatically delete audit logs after 30 days
auditSchema.index(
  { createdAt: 1 },
  {
    expireAfterSeconds: 30 * 24 * 60 * 60,
    name: "audit_ttl_30_days",
  },
);

export const Audit = mongoose.model("Audit", auditSchema);

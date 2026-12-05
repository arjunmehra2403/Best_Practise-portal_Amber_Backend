import "dotenv/config";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { User } from "./models.js";
await mongoose.connect(process.env.MONGO_URI);
if (!(await User.exists({ role: "admin" }))) {
  await User.create({
    name: "Admin",
    email: process.env.ADMIN_EMAIL,
    password: await bcrypt.hash(process.env.ADMIN_PASSWORD, 12),
    role: "admin",
  });
  console.log("Admin created");
} else console.log("Admin exists");
process.exit(0);

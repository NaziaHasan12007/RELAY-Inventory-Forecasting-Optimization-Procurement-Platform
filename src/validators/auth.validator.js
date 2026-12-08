const { z } = require("zod");

const registrationSchema = z.object({
  name: z.string({ error: "Name is required" })
    .trim()
    .min(2, "Name must be at least 2 characters")
    .max(100, "Name must be at most 100 characters"),
  email: z.string({ error: "Email is required" })
    .trim()
    .email("Invalid email address")
    .transform((value) => value.toLowerCase()),
  password: z.string({ error: "Password is required" })
    .min(12, "Password must be at least 12 characters")
    .max(128, "Password must be at most 128 characters"),
  confirmPassword: z.string().optional(),
  role: z.enum(["STORE_MANAGER"]).optional().default("STORE_MANAGER"),
}).strict().refine(
  (value) => value.confirmPassword === undefined || value.password === value.confirmPassword,
  {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  }
);

const verifyRegistrationSchema = z.object({
  email: z.string().trim().email("Invalid email address").transform((value) => value.toLowerCase()),
  otp: z.string().regex(/^\d{6}$/, "Verification code must be 6 digits"),
}).strict();

const loginSchema = z.object({
  email: z.string().trim().email("Invalid email address").transform((value) => value.toLowerCase()),
  password: z.string().min(1, "Password is required"),
}).strict();

const forgotPasswordSchema = z.object({
  email: z.string({ error: "Email is required" })
    .trim()
    .email("Invalid email address")
    .transform((value) => value.toLowerCase()),
}).strict();

const verifyPasswordResetOtpSchema = z.object({
  email: z.string({ error: "Email is required" })
    .trim()
    .email("Invalid email address")
    .transform((value) => value.toLowerCase()),
  otp: z.string().regex(/^\d{6}$/, "Verification code must be 6 digits"),
}).strict();

const passwordResetSchema = z.object({
  email: z.string({ error: "Email is required" })
    .trim()
    .email("Invalid email address")
    .transform((value) => value.toLowerCase()),
  resetToken: z.string().min(32, "Password reset token is required").max(128),
  newPassword: z.string({ error: "New password is required" })
    .min(12, "New password must be at least 12 characters")
    .max(128, "New password must be at most 128 characters"),
  confirmPassword: z.string().optional(),
}).strict().refine(
  (value) => value.confirmPassword === undefined || value.newPassword === value.confirmPassword,
  {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  }
);

module.exports = {
  registrationSchema,
  verifyRegistrationSchema,
  loginSchema,
  forgotPasswordSchema,
  verifyPasswordResetOtpSchema,
  passwordResetSchema,
};

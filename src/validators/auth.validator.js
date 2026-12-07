const { z } = require("zod");

const registrationSchema = z.object({
  name: z.string().trim().min(2).max(100),
  email: z.string().trim().email("Invalid email address").transform((value) => value.toLowerCase()),
  password: z.string().min(12).max(128),
  confirmPassword: z.string().min(1, "Please re-enter your password"),
  role: z.enum(["STORE_MANAGER"]),
}).strict().refine((value) => value.password === value.confirmPassword, {
  message: "Passwords do not match",
  path: ["confirmPassword"],
});

const verifyRegistrationSchema = z.object({
  email: z.string().trim().email("Invalid email address").transform((value) => value.toLowerCase()),
  otp: z.string().regex(/^\d{6}$/, "Verification code must be 6 digits"),
}).strict();

const loginSchema = z.object({
  email: z.string().trim().email("Invalid email address").transform((value) => value.toLowerCase()),
  password: z.string().min(1, "Password is required"),
}).strict();

module.exports = {
  registrationSchema,
  verifyRegistrationSchema,
  loginSchema,
};
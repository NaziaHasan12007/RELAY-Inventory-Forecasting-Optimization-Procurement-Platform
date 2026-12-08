const nodemailer = require("nodemailer");

const createTransporter = () => {
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  const from = process.env.SMTP_FROM || user;

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !from) {
    throw new Error("SMTP email configuration is incomplete");
  }

  if (Boolean(user) !== Boolean(pass)) {
    throw new Error("SMTP_USER and SMTP_PASS must be configured together");
  }

  return {
    from,
    transporter: nodemailer.createTransport({
      host,
      port,
      secure: process.env.SMTP_SECURE === "true" || port === 465,
      ...(user ? { auth: { user, pass } } : {}),
    }),
  };
};

const sendOtp = async ({ email, otp, subject, purpose }) => {
  const { from, transporter } = createTransporter();
  const text = [
    "RELAY",
    "Inventory, Forecasting, Optimization and Procurement Platform",
    "",
    `Your ${purpose} verification code is ${otp}.`,
    "This code expires in 5 minutes.",
    "",
    "Security notice: Never share this code with anyone. RELAY staff will never ask you for it.",
  ].join("\n");
  const html = `
    <div style="font-family:Arial,sans-serif;color:#1f2937;max-width:560px;margin:0 auto;padding:24px">
      <h1 style="color:#0f766e;margin-bottom:4px">RELAY</h1>
      <p style="color:#64748b;margin-top:0">Inventory, Forecasting, Optimization and Procurement Platform</p>
      <h2>${purpose === "registration" ? "Verify your email" : "Reset your password"}</h2>
      <p>Your verification code is:</p>
      <p style="font-size:28px;font-weight:bold;letter-spacing:6px;color:#0f172a">${otp}</p>
      <p>This code expires in <strong>5 minutes</strong>.</p>
      <p style="border-top:1px solid #e2e8f0;padding-top:16px">
        <strong>Security notice:</strong> Never share this code with anyone. RELAY staff will never ask you for it.
      </p>
    </div>`;

  await transporter.sendMail({
    from,
    to: email,
    subject,
    text,
    html,
  });
};

const sendRegistrationOtp = (email, otp) => sendOtp({
  email,
  otp,
  subject: "Your RELAY registration verification code",
  purpose: "registration",
});

const sendPasswordResetOtp = (email, otp) => sendOtp({
  email,
  otp,
  subject: "Your RELAY password reset verification code",
  purpose: "password reset",
});

module.exports = {
  sendRegistrationOtp,
  sendPasswordResetOtp,
};

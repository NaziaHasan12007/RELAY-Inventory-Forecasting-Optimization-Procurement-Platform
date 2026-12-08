const mockSendMail = jest.fn().mockResolvedValue({});
const mockCreateTransport = jest.fn(() => ({ sendMail: mockSendMail }));

jest.mock("nodemailer", () => ({
  createTransport: (...args) => mockCreateTransport(...args),
}));

const emailService = require("../src/services/email.service");

describe("authentication OTP emails", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    process.env.SMTP_HOST = "smtp.example.test";
    process.env.SMTP_PORT = "587";
    process.env.SMTP_FROM = "RELAY <noreply@example.test>";
    process.env.SMTP_USER = "smtp-user";
    process.env.SMTP_PASS = "smtp-password";
    process.env.SMTP_SECURE = "false";
  });

  test("sends registration verification codes to the supplied email", async () => {
    await emailService.sendRegistrationOtp("new-user@example.test", "123456");

    expect(mockSendMail).toHaveBeenCalledWith(expect.objectContaining({
      from: "RELAY <noreply@example.test>",
      to: "new-user@example.test",
      subject: "Your RELAY registration verification code",
      text: expect.stringContaining("123456"),
      html: expect.stringContaining("Never share this code with anyone"),
    }));
    expect(mockSendMail.mock.calls[0][0].text).toContain("expires in 5 minutes");
  });

  test("sends password reset codes to the supplied email", async () => {
    await emailService.sendPasswordResetOtp("user@example.test", "654321");

    expect(mockSendMail).toHaveBeenCalledWith(expect.objectContaining({
      to: "user@example.test",
      subject: "Your RELAY password reset verification code",
      text: expect.stringContaining("654321"),
      html: expect.stringContaining("Never share this code with anyone"),
    }));
    expect(mockSendMail.mock.calls[0][0].text).toContain("expires in 5 minutes");
  });

  test("propagates SMTP delivery failures to the caller", async () => {
    mockSendMail.mockRejectedValueOnce(new Error("SMTP unavailable"));

    await expect(emailService.sendRegistrationOtp("new-user@example.test", "123456"))
      .rejects.toThrow("SMTP unavailable");
  });
});

const prisma = require("../config/db");

const create = (data) => {
  return prisma.user.create({
    data,
  });
};

const findByEmail = (email) => {
  return prisma.user.findUnique({
    where: { email },
  });
};

const findById = (id) => {
  return prisma.user.findUnique({
    where: { id },
  });
};

const findRegistrationChallengeByEmail = (email) => {
  return prisma.registrationChallenge.findUnique({
    where: { email },
  });
};

const upsertRegistrationChallenge = (data) => {
  return prisma.registrationChallenge.upsert({
    where: { email: data.email },
    create: data,
    update: data,
  });
};

const deleteRegistrationChallengeById = (id) => {
  return prisma.registrationChallenge.deleteMany({
    where: { id },
  });
};

const incrementRegistrationAttempts = (id, maxAttempts) => {
  return prisma.registrationChallenge.updateMany({
    where: {
      id,
      attempts: { lt: maxAttempts },
    },
    data: {
      attempts: { increment: 1 },
    },
  });
};

const completeRegistration = (challenge) => {
  return prisma.$transaction(async (transaction) => {
    const user = await transaction.user.create({
      data: {
        name: challenge.name,
        email: challenge.email,
        password: challenge.passwordHash,
        role: challenge.role,
      },
    });

    await transaction.registrationChallenge.delete({
      where: { id: challenge.id },
    });

    return user;
  });
};

const findPasswordResetChallengeByEmail = (email) => {
  return prisma.passwordResetChallenge.findUnique({
    where: { email },
  });
};

const upsertPasswordResetChallenge = (data) => {
  return prisma.passwordResetChallenge.upsert({
    where: { email: data.email },
    create: data,
    update: data,
  });
};

const markPasswordResetChallengeVerified = ({
  id,
  resetTokenHash,
  verifiedAt,
  now,
  maxAttempts,
}) => {
  return prisma.passwordResetChallenge.updateMany({
    where: {
      id,
      verifiedAt: null,
      expiresAt: { gt: now },
      attempts: { lt: maxAttempts },
    },
    data: {
      resetTokenHash,
      verifiedAt,
    },
  });
};

const deletePasswordResetChallengeById = (id) => {
  return prisma.passwordResetChallenge.deleteMany({
    where: { id },
  });
};

const incrementPasswordResetAttempts = (id, maxAttempts) => {
  return prisma.passwordResetChallenge.updateMany({
    where: {
      id,
      attempts: { lt: maxAttempts },
    },
    data: {
      attempts: { increment: 1 },
    },
  });
};

const completePasswordReset = (challenge, passwordHash) => {
  return prisma.$transaction(async (transaction) => {
    await transaction.user.update({
      where: { id: challenge.userId },
      data: { password: passwordHash },
    });

    await transaction.passwordResetChallenge.delete({
      where: { id: challenge.id },
    });
  });
};

module.exports = {
  create,
  findByEmail,
  findById,
  findRegistrationChallengeByEmail,
  upsertRegistrationChallenge,
  deleteRegistrationChallengeById,
  incrementRegistrationAttempts,
  completeRegistration,
  findPasswordResetChallengeByEmail,
  upsertPasswordResetChallenge,
  markPasswordResetChallengeVerified,
  deletePasswordResetChallengeById,
  incrementPasswordResetAttempts,
  completePasswordReset,
};
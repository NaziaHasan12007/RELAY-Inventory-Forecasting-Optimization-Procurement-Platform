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

module.exports = {
  create,
  findByEmail,
  findById,
  findRegistrationChallengeByEmail,
  upsertRegistrationChallenge,
  deleteRegistrationChallengeById,
  incrementRegistrationAttempts,
  completeRegistration,
};
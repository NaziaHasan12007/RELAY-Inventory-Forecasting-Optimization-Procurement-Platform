
const express = require("express");
const cors = require("cors");

const productRoutes = require("./routes/product.routes");
const authRoutes = require("./routes/auth.routes");
const oauthRoutes = require("./routes/oauth.routes");

const errorHandler = require("./middleware/error.middleware");
const oauthErrorHandler = require("./middleware/oauth-error.middleware");
const notFound = require("./middleware/notFound.middleware");

const app = express();

app.use(cors());

app.use(express.urlencoded({ extended: false }));
app.use(express.json());

app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "RELAY API is running"
  });
});

app.use("/api/v1/products", productRoutes);
app.use("/api/v1/auth", authRoutes);
app.use("/oauth", oauthRoutes);

app.use(notFound);

app.use(oauthErrorHandler);
app.use(errorHandler);

module.exports = app;

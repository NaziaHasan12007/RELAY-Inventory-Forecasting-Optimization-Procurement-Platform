
const express = require("express");

const router = express.Router();

const productController = require("../controllers/product.controller");
const asyncHandler = require("../middleware/asyncHandler");
const authenticate = require("../middleware/authenticate-any.middleware");
const authorizeRoles = require("../middleware/authorizeRoles.middleware");
const authorizeScopes = require("../middleware/authorize-scopes.middleware");

router.use(authenticate, authorizeRoles("STORE_MANAGER"));

router.post(
  "/",
  authorizeScopes("inventory:write"),
  asyncHandler(productController.createProduct)
);

router.get(
  "/",
  authorizeScopes("inventory:read"),
  asyncHandler(productController.getAllProducts)
);

router.get(
  "/:id",
  authorizeScopes("inventory:read"),
  asyncHandler(productController.getProductById)
);

router.put(
  "/:id",
  authorizeScopes("inventory:write"),
  asyncHandler(productController.updateProduct)
);

router.delete(
  "/:id",
  authorizeScopes("inventory:write"),
  asyncHandler(productController.deleteProduct)
);

module.exports = router;

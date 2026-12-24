import path from "node:path";
import { fileURLToPath } from "node:url";
import cookieParser from "cookie-parser";
import express from "express";
import helmet from "helmet";
import { loadUser, requireUser } from "./auth.js";
import accountRoutes from "./routes/account.js";
import eventRoutes from "./routes/events.js";
import { HttpError } from "./http.js";

const app = express();
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const production = process.env.NODE_ENV === "production";

app.set("trust proxy", 1);
app.use((req, res, next) => {
  if (production && !req.secure) return res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);
  next();
});
app.use(helmet());
app.use(express.json({ limit: "50kb" }));
app.use(cookieParser());
app.use(loadUser);

app.use("/api/account", accountRoutes);
app.use("/api/events", requireUser, eventRoutes);
app.use("/api", (req, res) => res.status(404).json({ error: "Not found" }));

app.use(express.static(path.join(root, "dist")));
app.get("/{*page}", (req, res) => res.sendFile(path.join(root, "dist", "index.html")));

app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: "Something went wrong" });
});

const port = process.env.PORT || 4000;
app.listen(port, () => console.log(`Potluck is on http://localhost:${port}`));

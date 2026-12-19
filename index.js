import "dotenv/config";
import express from "express";
import router from "./routes.js";
import { seedAdmin } from "./memory.js";

const app = express();
const port = Number(process.env.PORT) || 3000;

app.use(express.json());
app.use(router);
app.use((req, res) => {
  res.status(404).json({ message: "Endpoint tidak ditemukan." });
});

await seedAdmin();
app.listen(port, () => {
  console.log(`API berjalan di http://localhost:${port}`);
});

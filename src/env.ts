// Load .env before anything reads process.env (import this first).
import { existsSync } from "node:fs";
if (existsSync(".env")) process.loadEnvFile(".env");

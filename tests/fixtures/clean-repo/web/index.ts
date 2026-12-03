import { createHash, randomBytes } from "node:crypto";
export const id = () => createHash("sha256").update(randomBytes(16)).digest("hex");
export const label = "ES256 support is planned";

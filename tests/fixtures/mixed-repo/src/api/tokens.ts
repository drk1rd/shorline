import jwt from "jsonwebtoken";
import { SignJWT, importPKCS8 } from "jose";

export async function sign(claims: object, pem: string) {
  const key = await importPKCS8(pem, "ES256");
  return new SignJWT(claims as any).setProtectedHeader({ alg: "ES256" }).sign(key);
}

export function legacy(claims: object, key: string) {
  return jwt.sign(claims, key, { algorithm: "RS256" });
}

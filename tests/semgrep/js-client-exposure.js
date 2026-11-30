"use client";
// Synthetic fixture for js-client-exposure.yaml. No real values.
import { createClient } from "@supabase/supabase-js";

// ruleid: js-service-role-key-in-client-code
const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);

// ruleid: js-client-exposed-secret
const stripe = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;

// ruleid: js-client-exposed-secret
const signing = import.meta.env.VITE_JWT_PRIVATE_KEY;

// ruleid: js-client-exposed-secret
const role = process.env["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"];

// ruleid: js-client-destructured-secret
const { REACT_APP_ADMIN_PASSWORD } = process.env;

// ok: js-client-destructured-secret
const { NEXT_PUBLIC_SITE_NAME } = process.env;

// ruleid: js-client-exposed-token
const openai = process.env.NEXT_PUBLIC_OPENAI_API_KEY;

// ok: js-client-exposed-secret, js-client-exposed-token
const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

// ok: js-client-exposed-secret
const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;

// ok: js-client-exposed-secret, js-service-role-key-in-client-code
const resetUrl = process.env.NEXT_PUBLIC_PASSWORD_RESET_URL;

// ok: js-client-exposed-secret
const flag = process.env.NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN;

// ok: js-client-exposed-secret
const mode = import.meta.env.VITE_PRIVATE_MODE;

// ok: js-client-exposed-secret
const serverOnly = process.env.STRIPE_SECRET_KEY;

// ruleid: js-client-exposed-secret
const awsSecret = process.env.NEXT_PUBLIC_AWS_SECRET_ACCESS_KEY;

// ruleid: js-client-exposed-token
const awsAccess = process.env.NEXT_PUBLIC_AWS_ACCESS_KEY;

// ruleid: js-client-exposed-secret
const optional = process.env?.NEXT_PUBLIC_JWT_SECRET;

// ruleid: js-client-exposed-secret
const viteIndexed = import.meta.env["VITE_DB_PASSWORD"];

// ruleid: js-client-destructured-secret
let { NEXT_PUBLIC_SESSION_SECRET } = process.env;

// ruleid: js-client-destructured-secret
const { VITE_ADMIN_PASSWORD } = import.meta.env;

// ruleid: js-client-destructured-secret
const { NEXT_PUBLIC_DB_PASSWORD = "" } = process.env;

export {
  openai,
  admin,
  stripe,
  signing,
  role,
  anon,
  publishable,
  resetUrl,
  flag,
  mode,
  serverOnly,
  awsSecret,
  awsAccess,
  optional,
  viteIndexed,
};

"use client";
// Dashboard shown after login.
import { createClient } from "@supabase/supabase-js";

const url = process.env.NEXT_PUBLIC_SUPABASE_URL ?? "";
const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY ?? "");
const stripeSecret = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;

export default async function Dashboard() {
  const { data } = await admin.from("invoices").select("*");
  return <pre data-billing={stripeSecret ? "on" : "off"}>{JSON.stringify(data)}</pre>;
}

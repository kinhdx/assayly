"use client";
// Dashboard shown after login: the anon key plus row level security.
import { createClient } from "@supabase/supabase-js";

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? "",
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "",
);

export default async function Dashboard() {
  const { data } = await supabase.from("invoices").select("*");
  return <pre>{JSON.stringify(data)}</pre>;
}

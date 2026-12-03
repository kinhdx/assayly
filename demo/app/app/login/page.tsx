"use client";
// Login form: only public, browser-safe keys.
import { createClient } from "@supabase/supabase-js";

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? "",
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "",
);
const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;

export default function Login() {
  return <form data-billing={publishable} onSubmit={() => supabase.auth.signInWithOtp({ email: "" })} />;
}

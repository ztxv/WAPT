"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";

export default function LoginPage() {
  const [message, setMessage] = useState("");

  async function signIn(formData: FormData) {
    const supabase = createClient();
    const { error } = await supabase.auth.signInWithPassword({
      email: String(formData.get("email")),
      password: String(formData.get("password")),
    });
    if (error) setMessage("That email and password don't match.");
    else window.location.assign("/notes");
  }

  return (
    <main>
      <h1>Sign in</h1>
      <form action={signIn}>
        <label>
          Email <input type="email" name="email" required />
        </label>
        <label>
          Password <input type="password" name="password" required />
        </label>
        <button>Sign in</button>
        {message && <p role="alert">{message}</p>}
      </form>
    </main>
  );
}

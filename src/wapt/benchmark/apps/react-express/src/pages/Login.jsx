import { useState } from "react";
import { api } from "../api.js";

export default function Login({ onDone }) {
  const [mode, setMode] = useState("login");
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      onDone(await api(`/account/${mode}`, { method: "POST", body: { email: form.get("email"), password: form.get("password") } }));
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <main>
      <h1>Potluck</h1>
      <p>Plan who brings what.</p>
      <form onSubmit={submit}>
        <label>
          Email <input name="email" type="email" required />
        </label>
        <label>
          Password <input name="password" type="password" minLength={10} required />
        </label>
        {error && <p role="alert">{error}</p>}
        <button>{mode === "login" ? "Log in" : "Create account"}</button>
      </form>
      <button className="link" onClick={() => setMode(mode === "login" ? "register" : "login")}>
        {mode === "login" ? "I'm new here" : "I have an account"}
      </button>
    </main>
  );
}

import Link from "next/link";

export default function Home() {
  return (
    <main>
      <h1>Field Notes</h1>
      <p>Write down what you saw on your walk. Private unless you share it.</p>
      <p>
        <Link href="/login">Sign in</Link> or go to <Link href="/notes">your notes</Link>.
      </p>
    </main>
  );
}

import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";

export const metadata: Metadata = { title: "Field Notes", description: "Notes from walks, with the weather." };

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  await headers(); // the nonce changes on every request, so pages can't be built ahead of time
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

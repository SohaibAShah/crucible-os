import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CrucibleOS — Enterprise AI Pre-Deployment Certification",
  description:
    "Autonomous adversarial red-teaming, chaos injection, and 4-layer structural auto-hardening for enterprise AI agents.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#0B0F17] text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}

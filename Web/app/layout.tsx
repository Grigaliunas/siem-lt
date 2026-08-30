import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL || "https://siem.lt"),
  title: "SIEM.LT — Kibernetinio saugumo situacija vienu žvilgsniu",
  description:
    "Lietuviška, lokaliai veikianti Threat Intelligence darbo vieta su interaktyvia MISP IP geolokacija, RSS radaru ir AI vertimu. Atviras kodas, Docker diegimas per kelias minutes.",
  icons: {
    icon: "/favicon.svg",
    shortcut: "/favicon.svg",
  },
  openGraph: {
    title: "SIEM.LT — Kibernetinio saugumo situacija vienu žvilgsniu",
    description: "Lokalus Threat Intelligence skydelis su MISP IP geolokacija ir aiškus kelias link pilno SIEM.",
    type: "website",
    locale: "lt_LT",
    images: [{ url: "/og.png", width: 1733, height: 910, alt: "SIEM.LT — Kibernetinio saugumo situacija. Vienu žvilgsniu." }],
  },
  twitter: {
    card: "summary_large_image",
    title: "SIEM.LT — Kibernetinio saugumo situacija vienu žvilgsniu",
    description: "Lokalus Threat Intelligence skydelis su MISP IP geolokacija ir aiškus kelias link pilno SIEM.",
    images: ["/og.png"],
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="lt" suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}

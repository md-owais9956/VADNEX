import type { Metadata } from "next";
import type { ReactNode } from "react";

import { LiveIndicator } from "@/components/layout/LiveIndicator";
import { Sidebar } from "@/components/layout/Sidebar";
import { LiveProvider } from "@/lib/live";

import "./globals.css";

export const metadata: Metadata = {
  title: "NetScope",
  description: "Understand Your Network. See Every Connection.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="flex min-h-screen">
        <LiveProvider>
          <Sidebar />
          <div className="flex min-w-0 flex-1 flex-col">
            <header className="flex h-12 items-center justify-between border-b border-ns-border px-6 print:hidden">
              <p className="text-xs text-ns-faint">See Every Connection.</p>
              <LiveIndicator />
            </header>
            <main className="min-w-0 flex-1 p-6">{children}</main>
          </div>
        </LiveProvider>
      </body>
    </html>
  );
}

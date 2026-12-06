"use client";

// The provider needs a client boundary: @glinr/theauth-react 0.9.0 ships without "use client".
import { TheAuthProvider } from "@glinr/theauth-react";
import type { ReactNode } from "react";

export function Providers({ children }: { children: ReactNode }) {
	return <TheAuthProvider basePath="/api/auth">{children}</TheAuthProvider>;
}

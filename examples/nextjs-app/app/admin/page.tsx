"use client";
import { TheAuthDashboard } from "@glinr/theauth-dashboard";
import "@glinr/theauth-dashboard/styles.css";

export default function AdminPage() {
	return <TheAuthDashboard apiUrl="/api/theauth" theme="dark" />;
}

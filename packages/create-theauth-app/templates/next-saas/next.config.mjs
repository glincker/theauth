/** @type {import('next').NextConfig} */
const nextConfig = {
	reactStrictMode: true,
	// theAuth lazy-imports every database driver. Bundling it fails on the ones you did not install.
	serverExternalPackages: ["@glinr/theauth"],
};

export default nextConfig;

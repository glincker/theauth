import { definePersistentDialectSuite } from "./persistent.js";

// Skipped unless THEAUTH_TEST_PG_URL is set. Uses a sibling database named <db>_persist.
definePersistentDialectSuite("postgres", process.env.THEAUTH_TEST_PG_URL);

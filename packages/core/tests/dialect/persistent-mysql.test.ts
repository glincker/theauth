import { definePersistentDialectSuite } from "./persistent.js";

// Skipped unless THEAUTH_TEST_MYSQL_URL is set. Uses a sibling database named <db>_persist.
definePersistentDialectSuite("mysql", process.env.THEAUTH_TEST_MYSQL_URL);

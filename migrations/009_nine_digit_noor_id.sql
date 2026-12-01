-- Phase: simplify NOOR ID to pure 9-digit sequential number.
-- Old format was "NOOR-XXXXXX". New format is exactly 9 digits (e.g. 100000001).

-- Server-side users table: convert existing IDs and set default generation style.
UPDATE users
SET noor_id = printf('%09d', 100000000 + id)
WHERE noor_id IS NULL OR noor_id LIKE 'NOOR-%';

-- Local profile (client vault)
UPDATE local_profile
SET noor_id = printf('%09d', 100000001)
WHERE noor_id LIKE 'NOOR-%' OR length(noor_id) != 9;

-- Contacts table: keep only pure 9-digit IDs going forward.
-- Existing non-numeric contacts stay as-is for compatibility; new ones must be 9 digits.

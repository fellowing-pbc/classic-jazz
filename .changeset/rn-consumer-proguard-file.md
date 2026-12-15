---
"@fellowing/cojson-core-rn": patch
---

The Android `build.gradle` no longer names a consumer ProGuard file the package doesn't have. Android Gradle Plugin 9 fails the release build on a missing one.

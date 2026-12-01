# android-build-config（Track N: ネイティブ Kotlin / Compose）

- `settings.gradle.kts` / `build.gradle.kts` / `gradle.properties` / `gradle/libs.versions.toml` / `gradle/wrapper/gradle-wrapper.properties`
- `app/build.gradle.kts`: compileSdk 37.2（AGP 9 の `compileSdk { version = release(37) { minorApiLevel = 2 } }`）、targetSdk 37、minSdk 24、R8、厳格リリース署名（デバッグ鍵フォールバック禁止）、16 KB 対応パッケージング
- `app/src/main/AndroidManifest.xml`、`res/xml/network_security_config.xml`（平文禁止・システム CA のみ・ピン無し）、`data_extraction_rules.xml` / `backup_rules.xml`、`proguard-rules.pro`、`baseline-prof.txt`

`com.example.forge` と `{{...}}` は案件の値に置き換える。Flutter（Track F）・Unity/Godot（Track U/G）にはこの AGP/Gradle を当てはめず、`references/01-2026-12-latest-stack.md` のトラック表に従う（ライブラリ版と NSC・マニフェスト方針は共通で使える）。

検証: ベース構成は android-play-forge 2.1.0 作成時に `./gradlew :app:assembleDebug` 成功を確認済み（Gradle 9.9.3 / AGP 9.5.3 / KGP 2.4.21 / JDK 21）。2.2.0 で追加した `-Pforge.*` / `REQUIRES_BACKEND` / `okhttp-dnsoverhttps`・Android 17 NPU 任意宣言を含む最終ビルドは、対象案件への組み込み後に必ず `./gradlew :app:assembleDebug` と `./gradlew :app:bundleRelease` で確認すること。

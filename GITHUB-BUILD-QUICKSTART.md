# FancyNetwork Sonar 2.1.50 Hardened V2 — GitHub Build

## Build locally / Codespaces

Linux / GitHub Codespaces:

```bash
chmod +x gradlew
./gradlew build-sonar --stacktrace
```

Windows:

```bat
gradlew.bat build-sonar --stacktrace
```

Velocity output:

`velocity/build/libs/Sonar-Velocity.jar`

## GitHub Actions

Push to branch `main`. Workflow `.github/workflows/gradle.yml` automatically builds Sonar and uploads these artifacts:

- Sonar-Bukkit
- Sonar-Paper
- Sonar-Bungee
- Sonar-Velocity

For Fancy Network on Velocity, download the `Sonar-Velocity` artifact and extract `Sonar-Velocity.jar`.

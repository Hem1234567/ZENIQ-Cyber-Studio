// Adds release signing (from src-tauri/gen/android/keystore.properties) to the generated
// Android project. Run after `tauri android init`.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const file = 'src-tauri/gen/android/app/build.gradle.kts';
if (!existsSync(file)) {
  console.error(`Missing ${file}. Run "npx tauri android init --ci" first.`);
  process.exit(1);
}
let s = readFileSync(file, 'utf8');

if (!s.includes('import java.io.FileInputStream')) {
  s = s.replace('import java.util.Properties', 'import java.io.FileInputStream\nimport java.util.Properties');
}

const signingConfigs = `    signingConfigs {
        create("release") {
            val keystorePropertiesFile = rootProject.file("keystore.properties")
            val keystoreProperties = Properties()
            if (keystorePropertiesFile.exists()) {
                keystoreProperties.load(FileInputStream(keystorePropertiesFile))
            }
            keyAlias = keystoreProperties["keyAlias"] as String
            keyPassword = keystoreProperties["password"] as String
            storeFile = file(keystoreProperties["storeFile"] as String)
            storePassword = keystoreProperties["password"] as String
        }
    }
`;

if (!s.includes('create("release")')) {
  s = s.replace(/\n    buildTypes \{/, `\n${signingConfigs}\n    buildTypes {`);
}

s = s.replace(
  /getByName\("release"\) \{/,
  'getByName("release") {\n            signingConfig = signingConfigs.getByName("release")',
);

if (!s.includes('signingConfig = signingConfigs.getByName("release")')) {
  console.error('Could not patch release signing in build.gradle.kts. The Tauri template changed.');
  process.exit(1);
}

writeFileSync(file, s);
console.log('Patched Android release signing in', file);

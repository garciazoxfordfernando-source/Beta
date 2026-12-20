# Bóveda — Documentación de Arquitectura, Recuperación y Estado

## 1. Arquitectura Modular

- **Identificador de aplicación**: `com.aistudio.bovedavault.xrkmpz`
- **Autoridad SAF / DocumentsProvider**: `com.aistudio.bovedavault.xrkmpz.documents`
- **Permisos**: únicamente `USE_BIOMETRIC` (sin acceso a `INTERNET` ni permisos amplios de almacenamiento).
- **Respaldo automático Android**: desactivado (`allowBackup="false"` y reglas de exclusión en `backup_rules.xml` y `data_extraction_rules.xml`).
- **Compilación release**: `isDebuggable = false`.

### Componentes principales
- `vault/crypto/KeyDerivationManager.kt`: Argon2id RFC 9106 (BouncyCastle 1.87; perfil de producción `32768 KiB`, `3` iteraciones, paralelismo `1`, sal de 32 bytes).
- `vault/crypto/EncryptionEngine.kt` y `DecryptionEngine.kt`: cifrado y descifrado autenticado AES-256-GCM por bloques en streaming (`64 KiB`), derivación de nonces únicos por bloque, AAD con `(fileId, chunkIndex, isFinal)`, verificación de SHA-256 y escritura atómica vía archivo temporal con `fsync`.
- `vault/crypto/FileKeyManager.kt`: clave aleatoria independiente de 256 bits por archivo (DEK) envuelta por la VMK.
- `vault/crypto/MasterKeyManager.kt`: gestión de VMK, verificación sin guardar contraseñas en texto plano y cambio de contraseña maestro sin recifrar bloques.
- `vault/crypto/RecoveryManager.kt`: Respaldo 1 (código de 24 caracteres o frase de usuario con Argon2id propio).
- `vault/crypto/DeviceRecoveryManager.kt`: Respaldo 2 vinculado a Android Keystore (no exportable, con `setUserAuthenticationRequired(true)`).
- `vault/storage/VaultConfiguration.kt`, `FileMetadataManager.kt`: aislamiento físico de exactamente dos bóvedas (`vault_primary` y `vault_secondary`). Todos los nombres, carpetas, búsquedas recientes y metadatos se guardan cifrados en `index.bvx`.
- `vault/storage/VaultLockManager.kt`: gestión de VMK en memoria volátil, cancelación de trabajos, cierre de flujos/pipes activos y borrado lógico de claves al bloquear.
- `vault/storage/AccessControlManager.kt`: política centralizada para UI y `VaultDocumentsProvider` (bloqueo obligatorio e inmutabilidad de archivos existentes en la Segunda bóveda).
- `vault/storage/FileImportManager.kt`, `FileExportManager.kt`, `PrivateTrashManager.kt`, `BackupManager.kt`, `VirtualStorageManager.kt`.
- `vault/provider/VaultDocumentsProvider.kt`: unidad virtual **Bóveda** integrada con Android SAF mediante `ParcelFileDescriptor.createReliablePipe()`.
- `vault/security/VaultIntegrityChecker.kt`, `SecurityAuditManager.kt`, `SecureWindowManager.kt` (`FLAG_SECURE`).

## 2. Flujos de Recuperación y Cambio de Teléfono

1. **Respaldo 1 (Usuario)**: código aleatorio de 120 bits (`XXXX-XXXX-...`) o frase propia (mín. 10 caracteres). Permite desbloquear o restablecer la llave maestra sin guardar la contraseña en claro.
2. **Respaldo 2 (Dispositivo Android)**: clave AES-256-GCM en Android Keystore vinculada al dispositivo mediante `BiometricPrompt`/credencial del sistema. No se traslada al cambiar de teléfono.
3. **Restablecer llave maestra**: procedimiento transaccional con copia de respaldo del manifiesto (`manifest.json.bak`), verificación previa y rollback automático en caso de error.
4. **Paquete de transferencia (`.bvdbackup`)**: incluye manifiesto portable (sin la ranura Keystore del dispositivo anterior), `index.bvx`, blobs `.bvd` y `integrity.json` con resúmenes SHA-256. Al restaurar en otro teléfono se verifica cada archivo y se solicita configurar el nuevo respaldo vinculado al dispositivo.
5. **Paquete portátil por archivo (`.bvdpack`)**: exportación cifrada independiente protegida por una frase de transferencia con Argon2id propio.

## 3. Informe de Estado Real

- **IMPLEMENTADO**: arquitectura de dos bóvedas, Argon2id RFC 9106, AES-256-GCM en streaming por bloques, índice cifrado, `VaultDocumentsProvider`, papelera privada cifrada, doble respaldo (usuario + Android Keystore/`BiometricPrompt`), exportación original y `.bvdpack`, transferencia `.bvdbackup`, `FLAG_SECURE`, verificación de seguridad no destructiva e interfaz Jetpack Compose en español.
- **COMPILADO**: compilación verificada exitosamente mediante `compile_applet` (Gradle / Android SDK).
- **PROBADO (JVM / Robolectric API 36)**: 12/12 pruebas ejecutadas con éxito (`./gradlew :app:testDebugUnitTest`):
  - Cifrado/descifrado (archivo vacío de 0 bytes, binario grande multi-bloque de 300 KiB y extensión desconocida).
  - Contraseña correcta e incorrecta y protección de metadatos en disco.
  - Cambio de contraseña maestra sin recifrar blobs `.bvd`.
  - Respaldo 1, respaldo 2 (backend simulado en JVM para Android Keystore) y restablecimiento de emergencia transaccional.
  - Detección de corrupción (bit-flip) e informe crítico sin alterar ni borrar el archivo dañado.
  - Exportación/importación `.bvdpack` y paquete completo `.bvdbackup`.
  - Papelera privada, restauración recursiva de carpetas y eliminación definitiva.
  - Independencia entre las dos bóvedas, `LOCK_ON_EXIT`, `NO_LOCK_ON_EXIT` y bloqueo automático por inactividad.
  - Rechazo de modificaciones y escrituras sobre archivos existentes en Segunda bóveda mediante `VaultDocumentsProvider` y rechazo total cuando la bóveda está bloqueada.
- **PROBADO EN DISPOSITIVO**: **NO REALIZADO** en este entorno (no hay dispositivo físico ni ADB/emulador accesible desde el agente).

## 4. Limitaciones Conocidas

- En memorias flash modernas Android no permite garantizar un borrado físico irrecuperable tras eliminar un archivo.
- `FLAG_SECURE` no impide capturas mediante cámaras externas ni controla otras aplicaciones.
- La autenticación real de hardware TEE/StrongBox en `AndroidKeystore` y la experiencia visual dentro de la app Archivos (`DocumentsUI`) requieren prueba manual en un dispositivo Android físico.
- El APK release firmado requiere que las variables de entorno del keystore de carga estén configuradas en el entorno de publicación.


## 5. Actualización Técnica Incorporada (Correcciones y Agregados)

- **Contenedor por bloques `BVD2` (`EncryptionEngine` / `DecryptionEngine`)**:
  - Cabecera autenticada: magic `"BVD2"` + versión `2` + longitud + `headerPayload` (`fileId`, `chunkSize`, `baseNonce`, `flags`) + etiqueta GCM dedicada con nonce derivado `-2L`.
  - Cada bloque almacena `chunkIndex (8B)`, `chunkNonce (12B)`, `isFinal (1B)`, `encLen (4B)` y `ciphertext+GCMTag` con AAD vinculando `SHA-256(headerPayload) || fileId || chunkIndex || chunkNonce || isFinal`.
  - Cierre estructural autenticado (`"BVDF"`) con nonce dedicado `-1L` que sella `originalSizeBytes`, `totalChunkCount`, `plaintextSha256` y `chainDigest` (cadena SHA-256 de todos los bloques).
  - Compatibilidad de lectura mantenida para archivos `BVD1`.
- **Bloqueo en caliente y sesiones (`VaultLockManager` / `VaultDocumentsProvider`)**:
  - Token `VaultSession` verificado en cada operación; invalidación inmediata y cancelación de `CancellationSignal` controlados al bloquear.
  - Cobertura de seguridad reforzada en `openFile`, `insert`, `update`, `delete`, `queryRoots`, `queryDocument`, `queryChildDocuments`, `openDocument`, `createDocument`, `deleteDocument`, `renameDocument`, `moveDocument`, `copyDocument` y `removeDocument`.
  - Limitación explícita de Android: la plataforma no garantiza el cierre forzado instantáneo de todos los `ParcelFileDescriptor` ya entregados por IPC a aplicaciones externas.
- **Argon2id seguro (`KeyDerivationManager`)**:
  - Se utiliza la biblioteca auditada BouncyCastle `1.87` (`Argon2BytesGenerator`, RFC 9106) sin implementación manual. No se incorpora binario JNI C/Rust propio al carecer de toolchain NDK/Cargo en este entorno.
  - Calibración dinámica según RAM libre (`32 MiB / 3 iteraciones` estándar, `16 MiB / 4 iteraciones` en dispositivos con poca RAM), semáforo de concurrencia, telemetría de tiempo/memoria y bloqueo contra ejecución en el hilo principal (ANR).
- **Paquete portable `BVDPACK2` (`FileExportManager`)**:
  - Incluye magic `"BVDPACK2"`, versión, `minReaderVersion`, parámetros de Argon2id, salt, `keyEnvelope`, `metaEnvelope`, etiqueta de autenticación sobre la cabecera JSON y stream `BVD2`. Nunca incluye contraseñas ni claves privadas de Android Keystore. Rechaza versiones futuras no soportadas y mantiene lectura de `BVDPACK1`.
- **Metadatos extendidos y diario transaccional (`FileMetadataManager` / `OperationJournalManager`)**:
  - `index.bvx` cifra también `operationHistory` y referencias a miniaturas. Al bloquear se limpian búsquedas recientes, rutas, mensajes de integridad e informe en memoria.
  - `journal.json` registra estados opacos (`STARTED`, `VERIFYING`, `COMMITTED`, `ROLLED_BACK`) para limpiar temporales y restaurar copias `.bak` tras interrupciones sin borrar bloques confirmados.
- **Pruebas Robolectric actualizadas (`./gradlew :app:testDebugUnitTest`)**: 18/18 verificadas en JVM (API 36), incluyendo alteración de cabecera, intercambio de `fileId`, reordenación/duplicación de bloques, nonce repetido, truncamiento, bytes finales, bloqueo en caliente con `CancellationSignal`, `openFile`/`insert`/`update`/`delete`, métricas Argon2id, `BVDPACK2`, historial cifrado y recuperación de operaciones interrumpidas.

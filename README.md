# UniChat 6.0 — seguridad y cifrado

Servidor Node.js + WebSocket + cliente PWA.

## Seguridad añadida
- **E2EE para chats privados (DM):** ECDH P-256 para acordar una clave y AES-256-GCM para cifrar cada mensaje/archivo en el navegador. El servidor recibe el texto cifrado.
- La clave privada E2EE se guarda como `CryptoKey` no extraíble en IndexedDB; no se envía al servidor.
- **Contraseñas con scrypt** y migración automática desde hashes SHA-256 antiguos.
- **Base de datos cifrada en reposo** con AES-256-GCM. Usa `UNICCHAT_DB_KEY` en producción; si no existe, se crea `data.key` local con permisos restrictivos.
- Sesiones con expiración, rate limiting básico y límites de payload WebSocket.
- Cabeceras de seguridad y validaciones de tamaño.

## Importante
Para producción real, serví UniChat detrás de **HTTPS/WSS**. Sin TLS, un atacante de red podría interferir con el login, el intercambio de claves o las llamadas aunque los mensajes DM estén cifrados de extremo a extremo.

El cifrado E2EE está implementado en **DM**. Grupos/canales siguen usando el control de acceso del servidor y cifrado en reposo; un sistema E2EE grupal requiere distribución y rotación de claves por miembro.

## Ejecutar
```bash
npm install
npm start
```
Abrí `http://localhost:8080`.

Para producción:
```bash
export UNICHAT_DB_KEY='una-clave-larga-y-aleatoria'
npm start
```

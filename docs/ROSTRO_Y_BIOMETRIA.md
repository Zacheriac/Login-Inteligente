# Fase 7: el rostro como factor (y por qué no vive en el servidor)

## Qué cambió respecto al proyecto original
El original capturaba tu rostro, lo comparaba con DeepFace y guardaba fotos. Eso tenía tres problemas serios:
1. **La biometría no se puede cambiar.** Si se filtra una foto de tu cara, no existe "restablecer cara".
2. **El liveness por parpadeo se vence con un video** (vulnerabilidad 8 de `ANTES_Y_DESPUES.md`).
3. **Es dato sensible** bajo la Ley N.° 29733: guardarlo exige obligaciones fuertes.

## Cómo se hace ahora: rostro del dispositivo + passkey
Cuando creas una passkey y tu equipo usa **Windows Hello (rostro)** o el **Face ID / huella** de tu celular:
- La verificación del rostro ocurre **dentro de tu dispositivo**, en su hardware seguro (TPM / Secure Enclave).
- El servidor **nunca ve ni recibe** tu cara: solo recibe una firma criptográfica que dice "esta persona fue verificada" (el bit *user verification*).
- Este proyecto exige `userVerification = required`: sin verificación biométrica o PIN, el servidor rechaza la firma (probado en `tests/test_passkeys.py`).
- Windows Hello y los celulares incluyen su propia detección de vida, mucho más robusta que un parpadeo en una webcam.

## Límites que debes conocer (muy buenos para una defensa)
- El servidor **no puede saber** si usaste rostro, huella o PIN: solo que el dispositivo verificó a una persona.
- Si alguien registra su propia cara en tu equipo desbloqueado, ese equipo lo aceptará: el factor es tan fuerte como la seguridad del dispositivo.
- Una passkey sincronizada en la nube del fabricante hereda la seguridad de esa cuenta.

## ¿Y el código DeepFace original?
Queda en el repositorio como **código heredado** (no está conectado a la app nueva). Si quieres estudiarlo, hazlo con datos tuyos y sin subir fotos al repositorio (`*.jpg` está en `.gitignore`).

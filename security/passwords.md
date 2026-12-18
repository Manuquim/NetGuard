# Filtro local de contraseñas

backend/passwords.bloom deriva de [Probable-Wordlists v2, Top1pt6Million](https://github.com/berzerk0/Probable-Wordlists) de berzerk0 y colaboradores. El filtro derivado se distribuye bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Fuente intermedia [password_blocklist](https://github.com/gchan/password_blocklist) 0.5.0 de Gordon Chan, [licencia MIT](password_blocklist.LICENSE), gem SHA-256 8904e381b8f6bb2552da36bd74f2bdcedcb942d773d1b9f9aa214f518b729265.

Se seleccionaron contraseñas frecuentes de corpus divulgados compatibles con 15 a 128 caracteres. Se normalizan con strip y casefold solo para consultar el filtro. Los 29 890 valores distintos se representan en 1 048 576 bits. Cada SHA-256 de UTF-8 aporta ocho enteros sin signo de 32 bits en orden big endian, módulo el número de bits, con bit menos significativo primero dentro del byte. No se envían consultas externas. Puede haber falsos positivos y contraseñas divulgadas ausentes.

Para actualizar, verificar procedencia, licencia y huella del paquete, procesar los datos sin ejecutar el paquete, revisar cobertura, regenerar el filtro, actualizar FILTER_SHA256 y repetir test_policy y test_password. La aplicación rechaza el arranque ante una huella distinta.

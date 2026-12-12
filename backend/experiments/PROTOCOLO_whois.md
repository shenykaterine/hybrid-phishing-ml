# Protocolo: prueba justa de WHOIS (fijado antes de medir)

Hipotesis H1: F1(URL+HTML+WHOIS) > F1(URL+HTML) en la prueba nueva.
Criterio de exito: diferencia pareada de F1 con limite inferior del IC95 bootstrap > 0.
Si no se cumple, se reporta como resultado negativo. No se cambia el criterio ni el umbral (0.5) segun resultados.

Entrenamiento: el mismo conjunto de la prueba temporal (sin cambios).

Prueba NUEVA (no usada en entrenamiento):
- Phishing: URLs de PhishTank verificadas, excluidas las 800 de la muestra de entrenamiento. Muestra aleatoria, semilla 7.
- Legitimos: URLs de PhiUSIIL con etiqueta legitima, excluidas las ya capturadas, excluidas de dominios de Tranco
  (para no repetir sitios populares). Muestra aleatoria, semilla 7.
- Se conservan solo filas con HTML valido (HTTP 200) y WHOIS consultado.

Reporte obligatorio: distribucion de antiguedad de dominio por clase (para ver si WHOIS solo mide popularidad),
porcentaje de WHOIS no disponible por clase, y resultados por configuracion con IC95.

---
## DESVIACION v2 (registrada despues de ver el resultado v1)
- Motivo: atajo de formato. Legitimos de entrenamiento casi sin 'www.' (0.2%); legitimos nuevos 100% con 'www.'.
  El v1 marcaba 308/349 legitimos nuevos como phishing.
- Cambio: se quita 'www.' de la URL antes de calcular las variables de URL, en entrenamiento y en prueba.
- Resultado v2 prueba nueva: H1 = +0.027 IC95 [+0.011, +0.045] -> criterio cumplido, CON LA DESVIACION.
- Resultado v1 (sin desviacion): H1 = +0.006 IC95 [-0.002, +0.013] -> criterio NO cumplido. Ambos se reportan.

## Pendiente conocido (no corregido, requiere decision)
- WHOIS no disponible se codifica como 0 (dominio nuevo): sesga el modelo desplegado contra sitios sin WHOIS.
- Dominios de segundo nivel de pais (.gov.uk, .com.br) cuentan como subdominio en NoOfSubDomain.

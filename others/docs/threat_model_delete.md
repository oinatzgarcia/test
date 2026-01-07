# ANÁLISIS DE SEGURIDAD - ENDPOINT DELETE
**Autor:** Mikel
**Fecha:** 17/12/2024

Aquí explico los riesgos que he visto al hacer la función de borrar vulnerabilidades y qué he puesto para protegerlo.

### 1. Riesgos detectados

He analizado lo que puede pasar si dejo esto abierto:

* **Que cualquiera borre cosas:**
    Si un usuario sin permisos o alguien de fuera puede borrar vulnerabilidades perdemos datos importantes del sistema. El riesgo es alto.

* **Ataques de fuerza bruta o saturación:**
    Si alguien lanza un script para intentar borrar muchas veces por segundo puede bloquear la base de datos aunque no tenga permisos.

* **Errores de información:**
    Si al intentar borrar algo que no existe el sistema devuelve errores raros de código, eso da pistas a los atacantes.

---

### 2. Soluciones aplicadas

Para arreglar esos problemas he programado lo siguiente:

1.  **Solo entra el Admin:**
    He usado la dependencia require_admin en el código. Antes de ejecutar nada el sistema mira si el usuario tiene el rol de Administrador. Si es un usuario sin permisos le da un error 403 y no le deja pasar.

2.  **Límite de peticiones:**
    He puesto un limitador de 5 peticiones por minuto. Así evito que saturen el servidor intentando borrar masivamente.

3.  **Manejo de errores:**
    Si intentas borrar un ID que no existe devuelvo un error 404 estándar, sin dar detalles internos de la base de datos ni de la tecnología que usamos.

### 3. Conclusión

Con estas medidas el borrado es seguro porque solo el admin puede hacerlo y tenemos protección contra abusos de repetición.
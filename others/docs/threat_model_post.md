# ENDPOINT POST
**Autor:** Mikel
**Fecha:** 17/12/2024

"""
Aquí explico los problemas de seguridad que he visto al diseñar la función de 
crear datos y justifico por qué he programado la validación de forma manual
en lugar de usar métodos automáticos estándar.
"""

### Justificación

Al analizar la entrada de datos, me han preocupado principalmente estos puntos:

* **Ataques ReDoS (Regular Expression Denial of Service):**
    Existe un riesgo real si validamos formatos de texto complejos usando Expresiones Regulares (Regex). Un atacante podría enviar una cadena diseñada específicamente para bloquear el procesador del servidor, causando una denegación de servicio.

* **Integridad de Datos:**
    Si permitimos entrar IDs con formatos incorrectos o basura, podemos romper el frontend o causar fallos en cascada al intentar leer esos datos.

* **Suplantación de Identidad:**
    Que un usuario sin privilegios intente llenar la base de datos de información falsa.


### Soluciones Implementadas

Para solucionar estos problemas, he aplicado las siguientes medidas técnicas:

#### Validación Manual
He decidido NO usar expresiones regulares para validar el formato del ID.
En su lugar, he implementado una validación lógica usando funciones nativas de Python split, startswith, isdigit.

* **¿Por qué esta decisión?**
    1.  Seguridad: Es totalmente inmune a ataques ReDoS.
    2.  Rendimiento: Es más rápido de ejecutar para la CPU.
    3.  Mantenibilidad: El código es mucho más fácil de leer y entender para cualquier compañero que lo revise.

#### Doble Validación
Aunque el esquema de Pydantic schemas.py ya realiza una comprobación de tipos, he añadido una segunda capa de validación estricta en el propio endpoint.
Esto asegura que, incluso si el esquema falla, se modifica por error o tiene alguna vulnerabilidad, mi lógica de negocio protege la base de datos. Además, me permite devolver mensajes de error personalizados y útiles al usuario en lugar de errores genéricos.

#### Control de Duplicados
Antes de guardar nada, realizo una consulta select para verificar si el ID ya existe. Si encuentro una coincidencia, devuelvo un error 409. Esto protege la integridad de la base de datos y evita excepciones de SQL no controladas.

#### Control de Acceso
Uso el decorador require_admin para restringir el acceso. Solo los usuarios con el rol explícito de Administrador pueden llegar a ejecutar este código.

### Nota para Chispas

El endpoint es robusto y seguro. La decisión de evitar las expresiones regulares y optar por una validación manual redundante garantiza que tenemos control total sobre los datos que entran en el sistema, sin depender de cajas negras que puedan ser vulnerables.
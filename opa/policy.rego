package portal.abac

import rego.v1

# Denegacion por defecto (Zero Trust/principio de minimo privilegio)
default allow := false

# matriz de propositos permitidos por rol, lo que previene function creep
propositos_por_rol := {
    "ejecutivo_sucursal": {"validacion_identidad", "apertura_cuenta"},
    "analista_fraude": {"investigacion_fraude", "auditoria_transaccional"},
    "oficial_privacidad": {"sanitizacion_arco", "auditoria_cumplimiento"},
    "soporte_tecnico": {"verificacion_estado_cuenta"},
}

# campos pii minimos autorizados segun el proposito declarado, o sea minimizacion de datos
campos_por_proposito := {
    "validacion_identidad": {"nombre_completo", "curp"},
    "apertura_cuenta": {"nombre_completo", "curp", "rfc", "numero_cuenta"},
    "investigacion_fraude": {"nombre_completo", "rfc", "numero_cuenta"},
    "auditoria_transaccional": {"numero_cuenta"},
    "sanitizacion_arco": {"token_opaco"},
    "auditoria_cumplimiento": {"token_opaco"},
    "verificacion_estado_cuenta": {"nombre_completo"},
}

# acciones permitidas por rol pj: tokenizar
acciones_por_rol := {
    "ejecutivo_sucursal": {"tokenize", "detokenize"},
    "analista_fraude": {"detokenize"},
    "oficial_privacidad": {"sanitize", "download_certificate"},
    "soporte_tecnico": {"detokenize"},
}

# regla principal para conceder acceso solo si se cumplen las 4 condiciones siguientes
allow if {
    rol_valido
    accion_permitida
    proposito_autorizado
    horario_laboral_valido
    minimizacion_cumplida
}

rol_valido if {
    input.subject.role in object.keys(propositos_por_rol)
    input.subject.active == true
}

accion_permitida if {
    permitidas := acciones_por_rol[input.subject.role]
    input.action in permitidas
}

proposito_autorizado if {
    permitidos := propositos_por_rol[input.subject.role]
    input.context.purpose in permitidos
}

# regla  contextual de reestrinccion en horario operativo 07:00 a 21:00 hrs excepto oficial de privacidad
horario_laboral_valido if {
    input.subject.role == "oficial_privacidad"
}

horario_laboral_valido if {
    input.context.hour >= 7
    input.context.hour <= 21
}

# funcion qu verifica que los campos de informacion solicitados sean un subconjunto del proposito
minimizacion_cumplida if {
    autorizados := campos_por_proposito[input.context.purpose]
    solicitados := {campo | some campo in input.resource.requested_fields}
    count(solicitados - autorizados) == 0
}

# para dar motivos explicitos de rechazo para registrarlos en el SIEM frente a acciones riesgosas
deny_reasons contains "Rol inactivo o no reconocido en el catalogo ABAC." if {
    not rol_valido
}

deny_reasons contains sprintf("El rol '%v' no tiene autorizada la accion '%v'.", [input.subject.role, input.action]) if {
    rol_valido
    not accion_permitida
}

deny_reasons contains sprintf("FUNCTION CREEP BLOQUEADO: El proposito '%v' no corresponde al rol '%v'.", [input.context.purpose, input.subject.role]) if {
    rol_valido
    not proposito_autorizado
}

deny_reasons contains sprintf("Acceso fuera de ventana operativa permitida (hora recibida: %v:00).", [input.context.hour]) if {
    rol_valido
    not horario_laboral_valido
}

deny_reasons contains "VIOLACION DE MINIMIZACION: Se solicitaron campos PII innecesarios para el proposito." if {
    proposito_autorizado
    not minimizacion_cumplida
}
package com.example.partner

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

fun Application.module() {
    val cfg = environment.config.config("jwt")
    val der = Base64.getMimeDecoder().decode(cfg.property("publicKey").getString()
        .replace(Regex("-----[A-Z ]+-----"), ""))
    val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(der)) as RSAPublicKey
    check(cfg.property("algorithm").getString() == "RS384") { "unsupported jwt algorithm" }

    install(Authentication) {
        jwt("partner") {
            verifier(JWT.require(Algorithm.RSA384(pub, null)).withIssuer(cfg.property("issuer").getString()).build())
            validate { cred -> JWTPrincipal(cred.payload) }
        }
    }
    routing {
        authenticate("partner") {
            get("/orders") { call.respondText("[]") }
        }
    }
}

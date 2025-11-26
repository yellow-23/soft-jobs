const jwt = require("jsonwebtoken");
require("dotenv").config();

// a) verificar existencia de credenciales en body o query
const verificarCredenciales = (req, res, next) => {
  const email = (req.body && req.body.email) || (req.query && req.query.email);
  const password = (req.body && req.body.password) || (req.query && req.query.password);
  if (!email || !password) {
    return res.status(400).json({ error: "Faltan credenciales (email y password)" });
  }
  // normalize into req.body for handlers that expect it
  req.body = Object.assign({}, req.body, { email, password });
  next();
};

// b) validar token en headers.Authorization
const validarToken = (req, res, next) => {
  try {
    const authHeader = req.header("Authorization");
    if (!authHeader) throw new Error("Falta Authorization");

    const token = authHeader.split(" ")[1]; // "Bearer token"
    if (!token) throw new Error("Token no enviado");

    const payload = jwt.verify(token, process.env.JWT_SECRET);
    // guardamos el email en la request para usarlo luego
    req.email = payload.email;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Token inválido o expirado" });
  }
};

// c) logger simple
const logger = (req, _res, next) => {
  console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
  next();
};

module.exports = { verificarCredenciales, validarToken, logger };

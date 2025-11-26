const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const pool = require("../db/db");
const { verificarCredenciales, validarToken, logger } = require("../middleware/middleware");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
// accept URL encoded bodies (form submissions) so tools like Postman can send form data
app.use(express.urlencoded({ extended: true }));
app.use(logger);

// --------- RUTA POST /usuarios (registro) ---------
app.post("/usuarios", verificarCredenciales, async (req, res) => {
  try {
    const { email, password, rol, lenguage } = req.body;

    // encriptar contraseña
    const passwordHash = await bcrypt.hash(password, 10);

    const query =
      "INSERT INTO usuarios (email, password, rol, lenguage) VALUES ($1, $2, $3, $4) RETURNING id, email, rol, lenguage";
    const values = [email, passwordHash, rol, lenguage];

    const { rows } = await pool.query(query, values);
    res.status(201).json(rows[0]);
  } catch (err) {
    console.error(err);
    if (err.code === "23505") {
      return res.status(409).json({ error: "El email ya está registrado" });
    }
    res.status(500).json({ error: "Error en el servidor" });
  }
});

// --------- RUTA POST /login ---------
app.post("/login", verificarCredenciales, async (req, res) => {
  try {
    // verificarCredenciales normalized values into req.body
    const { email, password } = req.body;
    console.log('Login attempt for:', email);

    const { rows } = await pool.query(
      "SELECT * FROM usuarios WHERE email = $1",
      [email]
    );
    const usuario = rows[0];

    if (!usuario)
      return res.status(401).json({ error: "Credenciales inválidas" });

    const passwordValida = await bcrypt.compare(password, usuario.password);
    if (!passwordValida)
      return res.status(401).json({ error: "Credenciales inválidas" });

    // firmar token con el email en el payload
    const token = jwt.sign({ email: usuario.email }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    });

    res.json({ token });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: "Error en el servidor" });
  }
});

// --------- RUTA GET /usuarios (perfil) ---------
app.get("/usuarios", validarToken, async (req, res) => {
  try {
    const email = req.email; // viene del middleware validarToken
    console.log('Email from token:', email);

    const { rows } = await pool.query(
      "SELECT id, email, rol, lenguage FROM usuarios WHERE email = $1",
      [email]
    );
    const usuario = rows[0];

    if (!usuario)
      return res.status(404).json({ error: "Usuario no encontrado" });

    res.json(usuario);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error en el servidor" });
  }
});

// --------- MANEJADOR DE ERRORES GENERAL ---------
app.use((err, _req, res, _next) => {
  console.error("Error no controlado:", err);
  res.status(500).json({ error: "Error inesperado en el servidor" });
});

app.listen(PORT, () => {
  console.log(`Servidor escuchando en http://localhost:${PORT}`);
});

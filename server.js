const express = require('express');
const fs = require('fs').promises;
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;

app.use(express.json());

const archivoTareas = path.join(__dirname, 'tareas.json');
const archivoUsuarios = path.join(__dirname, 'usuarios.json');

const JWT_SECRET = 'clave_secreta';

async function obtenerTareas() {
  try {
    const data = await fs.readFile(archivoTareas, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    if (error.code === 'ENOENT') {
      await fs.writeFile(archivoTareas, JSON.stringify([], null, 2));
      return [];
    }
    throw error;
  }
}

async function guardarTareas(tareas) {
  await fs.writeFile(archivoTareas, JSON.stringify(tareas, null, 2), 'utf8');
}

async function obtenerUsuarios() {
  try {
    const data = await fs.readFile(archivoUsuarios, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    if (error.code === 'ENOENT') {
      await fs.writeFile(archivoUsuarios, JSON.stringify([], null, 2));
      return [];
    }
    throw error;
  }
}

async function guardarUsuarios(usuarios) {
  await fs.writeFile(archivoUsuarios, JSON.stringify(usuarios, null, 2), 'utf8');
}

function autenticarToken(req, res, next) {

  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ')
    ? authHeader.split(' ')[1]
    : null;

  if (!token) {
    return res.status(401).json({ error: 'Acceso denegado. Falta token.' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token inválido.' });
    req.user = user; 
    next();
  });
}

app.get('/', (req, res) => {
  res.send('Servidor backend funcionando 🚀');
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'username y password son obligatorios' });
  }

  try {
    const usuarios = await obtenerUsuarios();

    const existe = usuarios.find(u => u.username === username);
    if (existe) {
      return res.status(409).json({ error: 'El usuario ya existe' });
    }

    const hash = await bcrypt.hash(password, 10);

    const nuevoUsuario = {
      id: usuarios.length > 0 ? usuarios[usuarios.length - 1].id + 1 : 1,
      username,
      password: hash
    };

    usuarios.push(nuevoUsuario);
    await guardarUsuarios(usuarios);

    res.status(201).json({ mensaje: 'Usuario registrado' });
  } catch (error) {
    res.status(500).json({ error: 'Error al registrar usuario' });
  }
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'username y password son obligatorios' });
  }

  try {
    const usuarios = await obtenerUsuarios();
    const usuario = usuarios.find(u => u.username === username);

    if (!usuario) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    const ok = await bcrypt.compare(password, usuario.password);
    if (!ok) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    const payload = { id: usuario.id, username: usuario.username };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });

    res.json({ mensaje: 'Login exitoso', token });
  } catch (error) {
    res.status(500).json({ error: 'Error al iniciar sesión' });
  }
});

app.get('/tareas', autenticarToken, async (req, res) => {
  try {
    const tareas = await obtenerTareas();
    res.json(tareas);
  } catch (error) {
    res.status(500).json({ error: 'Error al leer las tareas' });
  }
});

app.post('/tareas', autenticarToken, async (req, res) => {
  const { titulo, descripcion } = req.body;

  if (!titulo || !descripcion) {
    return res.status(400).json({
      error: 'El título y la descripción son obligatorios'
    });
  }

  try {
    const tareas = await obtenerTareas();
    const nuevoId = tareas.length > 0 ? tareas[tareas.length - 1].id + 1 : 1;

    const nuevaTarea = { id: nuevoId, titulo, descripcion };

    tareas.push(nuevaTarea);
    await guardarTareas(tareas);

    res.status(201).json({ mensaje: 'Tarea creada', tarea: nuevaTarea });
  } catch (error) {
    res.status(500).json({ error: 'Error al guardar la tarea' });
  }
});

app.put('/tareas/:id', autenticarToken, async (req, res) => {
  const id = parseInt(req.params.id);
  const { titulo, descripcion } = req.body;

  try {
    const tareas = await obtenerTareas();
    const index = tareas.findIndex(t => t.id === id);

    if (index === -1) {
      return res.status(404).json({ error: 'Tarea no encontrada' });
    }

    tareas[index].titulo = titulo ?? tareas[index].titulo;
    tareas[index].descripcion = descripcion ?? tareas[index].descripcion;

    await guardarTareas(tareas);

    res.json({ mensaje: 'Tarea actualizada', tarea: tareas[index] });
  } catch (error) {
    res.status(500).json({ error: 'Error al actualizar la tarea' });
  }
});

app.delete('/tareas/:id', autenticarToken, async (req, res) => {
  const id = parseInt(req.params.id);

  try {
    const tareas = await obtenerTareas();
    const index = tareas.findIndex(t => t.id === id);

    if (index === -1) {
      return res.status(404).json({ error: 'Tarea no encontrada' });
    }

    const eliminada = tareas.splice(index, 1)[0];
    await guardarTareas(tareas);

    res.json({ mensaje: 'Tarea eliminada', tarea: eliminada });
  } catch (error) {
    res.status(500).json({ error: 'Error al eliminar la tarea' });
  }
});

app.use((req, res, next) => {
  res.status(404).json({ error: 'Ruta no encontrada' });
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(err.status || 500).json({
    error: err.message || 'Error interno del servidor'
  });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
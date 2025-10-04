import express from "express";
import axios from "axios";
import cors from "cors";
import dotenv from "dotenv";
import mysql from "mysql2";
import bcrypt from "bcryptjs";
import { v4 as uuidv4 } from "uuid";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

/* -----------------------------------------------
 🛠️  MySQL Connection
----------------------------------------------- */
const db = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});

db.connect((err) => {
  if (err) {
    console.error(" MySQL connection error:", err);
  } else {

    // Auto-create tables if not exists
    const createDesignsTable = `
      CREATE TABLE IF NOT EXISTS user_designs (
        id BIGINT PRIMARY KEY,
        userId VARCHAR(100) NOT NULL,
        name VARCHAR(255) NOT NULL,
        viewMode VARCHAR(100),
        elements JSON,
        connections JSON,
        partsCount INT DEFAULT 0,
        createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `;
    
    const createUsersTable = `
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id VARCHAR(100) UNIQUE NOT NULL,
        first_name VARCHAR(100) NOT NULL,
        last_name VARCHAR(100) NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        organization VARCHAR(255) NOT NULL,
        role ENUM('architect', 'engineer', 'designer', 'researcher', 'student', 'other') NOT NULL,
        email_verified BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        last_login TIMESTAMP NULL,
        is_active BOOLEAN DEFAULT TRUE
      )
    `;
    
  
    db.query(createDesignsTable, (err) => {
      if (err) console.error("⚠️ Designs table creation error:", err);
      else console.log("✅ Table 'user_designs' is ready");
    });
    
    db.query(createUsersTable, (err) => {
      if (err) console.error("⚠️ Users table creation error:", err);
    });
    
    
  }
});

/* -----------------------------------------------
 👤 User Registration
----------------------------------------------- */
app.post("/api/register", async (req, res) => {
  try {
    const { firstName, lastName, email, password, organization, role } = req.body;

    // Validate required fields
    if (!firstName || !lastName || !email || !password || !organization || !role) {
      return res.status(400).json({ 
        error: "All fields are required",
        details: "firstName, lastName, email, password, organization, and role are required"
      });
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ error: "Invalid email format" });
    }

    // Validate password strength
    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters long" });
    }

    if (!/(?=.*[a-z])(?=.*[A-Z])(?=.*\d)/.test(password)) {
      return res.status(400).json({ 
        error: "Password must contain at least one uppercase letter, one lowercase letter, and one number" 
      });
    }

    // Check if user already exists
    const checkUserQuery = "SELECT id FROM users WHERE email = ?";
    db.query(checkUserQuery, [email], async (err, results) => {
      if (err) {
        console.error("❌ User check error:", err);
        return res.status(500).json({ error: "Database error during user check" });
      }

      if (results.length > 0) {
        return res.status(409).json({ error: "User with this email already exists" });
      }

      try {
        // Hash password
        const saltRounds = 12;
        const passwordHash = await bcrypt.hash(password, saltRounds);
        
        // Generate unique user ID
        const userId = uuidv4();
        
        // Insert new user
        const insertUserQuery = `
          INSERT INTO users (user_id, first_name, last_name, email, password_hash, organization, role)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `;
        
        db.query(
          insertUserQuery,
          [userId, firstName, lastName, email, passwordHash, organization, role],
          (err, result) => {
            if (err) {
              console.error("❌ User registration error:", err);
              return res.status(500).json({ error: "Failed to create user account" });
            }

            console.log("✅ New user registered:", { userId, email, role });
            res.status(201).json({
              message: "User registered successfully",
              user: {
                userId,
                firstName,
                lastName,
                email,
                organization,
                role,
                createdAt: new Date().toISOString()
              }
            });
          }
        );
      } catch (hashError) {
        console.error("❌ Password hashing error:", hashError);
        res.status(500).json({ error: "Failed to process password" });
      }
    });
  } catch (error) {
    console.error("❌ Registration error:", error);
    res.status(500).json({ error: "Internal server error during registration" });
  }
});

/* -----------------------------------------------
 🔐 User Login
----------------------------------------------- */
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    // Find user by email
    const getUserQuery = "SELECT * FROM users WHERE email = ? AND is_active = TRUE";
    db.query(getUserQuery, [email], async (err, results) => {
      if (err) {
        console.error("❌ Login query error:", err);
        return res.status(500).json({ error: "Database error during login" });
      }

      if (results.length === 0) {
        return res.status(401).json({ error: "Invalid email or password" });
      }

      const user = results[0];

      try {
        // Verify password
        const isValidPassword = await bcrypt.compare(password, user.password_hash);
        
        if (!isValidPassword) {
          return res.status(401).json({ error: "Invalid email or password" });
        }

        // Update last login
        const updateLoginQuery = "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE user_id = ?";
        db.query(updateLoginQuery, [user.user_id]);

        console.log("✅ User logged in:", { userId: user.user_id, email });
        res.json({
          message: "Login successful",
          user: {
            userId: user.user_id,
            firstName: user.first_name,
            lastName: user.last_name,
            email: user.email,
            organization: user.organization,
            role: user.role,
            lastLogin: new Date().toISOString()
          }
        });
      } catch (compareError) {
        console.error("❌ Password comparison error:", compareError);
        res.status(500).json({ error: "Failed to verify password" });
      }
    });
  } catch (error) {
    console.error("❌ Login error:", error);
    res.status(500).json({ error: "Internal server error during login" });
  }
});

/* -----------------------------------------------
 💾 Save a New Design
----------------------------------------------- */
app.post("/save", (req, res) => {
  const { id, userId, name, viewMode, elements, connections, partsCount } = req.body;

  const sql = `
    INSERT INTO user_designs (id, userId, name, viewMode, elements, connections, partsCount)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `;

  db.query(
    sql,
    [id, userId, name, viewMode, JSON.stringify(elements), JSON.stringify(connections), partsCount],
    (err) => {
      if (err) {
        console.error("❌ Save error:", err);
        return res.status(500).json({ error: "Failed to save design" });
      }
      res.json({ message: "✅ Design saved successfully" });
    }
  );
});

/* -----------------------------------------------
 📋 2. Get All Designs for a User
----------------------------------------------- */
app.get("/list/:userId", (req, res) => {
  const { userId } = req.params;
  const sql = "SELECT * FROM user_designs WHERE userId = ? ORDER BY createdAt DESC";

  db.query(sql, [userId], (err, results) => {
    if (err) {
      console.error("❌ Fetch error:", err);
      return res.status(500).json({ error: "Failed to fetch designs" });
    }
    res.json(results);
  });
});

/* -----------------------------------------------
 🔍 3. Load a Single Design
----------------------------------------------- */
app.get("/load/:userId/:id", (req, res) => {
  const { userId, id } = req.params;
  const sql = "SELECT * FROM user_designs WHERE userId = ? AND id = ?";

  db.query(sql, [userId, id], (err, results) => {
    if (err) {
      console.error("❌ Load error:", err);
      return res.status(500).json({ error: "Failed to load design" });
    }
    res.json(results[0] || {});
  });
});

/* -----------------------------------------------
 ✏️ 4. Update an Existing Design
----------------------------------------------- */
app.put("/update/:userId/:id", (req, res) => {
  const { userId, id } = req.params;
  const { name, viewMode, elements, connections, partsCount } = req.body;

  const sql = `
    UPDATE user_designs
    SET name = ?, viewMode = ?, elements = ?, connections = ?, partsCount = ?
    WHERE userId = ? AND id = ?
  `;

  db.query(
    sql,
    [name, viewMode, JSON.stringify(elements), JSON.stringify(connections), partsCount, userId, id],
    (err) => {
      if (err) {
        console.error("❌ Update error:", err);
        return res.status(500).json({ error: "Failed to update design" });
      }
      res.json({ message: "✅ Design updated successfully" });
    }
  );
});

/* -----------------------------------------------
 🗑️ 5. Delete a Design
----------------------------------------------- */
app.delete("/delete/:userId/:id", (req, res) => {
  const { userId, id } = req.params;
  const sql = "DELETE FROM user_designs WHERE userId = ? AND id = ?";

  db.query(sql, [userId, id], (err) => {
    if (err) {
      console.error("❌ Delete error:", err);
      return res.status(500).json({ error: "Failed to delete design" });
    }
    res.json({ message: "🗑️ Design deleted successfully" });
  });
});

/* -----------------------------------------------
 🛠️ API Template Endpoints
----------------------------------------------- */
app.get("/api/tools", async (req, res) => {
  try {
    res.json({
      message: "Design tools template - ready for your custom tools.",
      tools: [
        { name: "Design Tool Template", description: "Ready for your custom tools integration.", icon: "🛠️" },
      ],
    });
  } catch (error) {
    console.error("🧰 Tools Error:", error.message);
    res.status(500).json({ error: "Failed to load tools info" });
  }
});

/* -----------------------------------------------
 ✅ Default Route
----------------------------------------------- */
app.get("/", (req, res) => {
  res.send("🚀 Design Platform + MySQL Backend is Live and Ready!");
});

/* -----------------------------------------------
 🧠 Start Server
----------------------------------------------- */
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`✅ Server running on port ${PORT}`));

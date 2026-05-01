const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());


mongoose.connect("mongodb://127.0.0.1:27017/auth-demo");


const User = mongoose.model("User", {
  email: String,
  password: String
});

const SECRET = "mysecretkey";

app.post("/registeruser", async (req, res) => {
  const { email, password } = req.body;

  const hashed = await bcrypt.hash(password, 5);

  const user = new User({
    email,
    password: hashed
  });

  await user.save();

  res.send("User Registered");
});


app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = await User.findOne({ email });

  if (!user) return res.send("User not found");

  const match = await bcrypt.compare(password, user.password);

  if (!match) return res.send("Wrong password");

  const token = jwt.sign({ id: user._id }, SECRET);

  res.send({ token });
});


function auth(req, res, next) {
  const token = req.headers.authorization;

  if (!token) return res.send("No token");

  try {
    const data = jwt.verify(token, SECRET);
    req.user = data;
    next();
  } catch {
    res.send("Invalid token");
  }
}


app.get("/profile", auth, async (req, res) => {
  const user = await User.findById(req.user.id);
  res.send(user);
});


app.post("/logout", (req, res) => {
  res.send("Logout done (just delete token)");
});

app.listen(3000, () => {
  console.log("Server running on port 3000");
});
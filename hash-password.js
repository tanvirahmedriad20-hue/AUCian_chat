const crypto = require("crypto");
const readline = require("readline");

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
});

rl.question("Enter a new Host Panel password (do not share it): ", (password) => {
  const trimmed = password.trim();

  if (!trimmed) {
    console.error("Password cannot be empty.");
    rl.close();
    process.exit(1);
  }

  const hash = crypto
    .createHash("sha256")
    .update(trimmed)
    .digest("hex");

  console.log("\nHOST_PASSWORD_HASH=");
  console.log(hash);
  rl.close();
});

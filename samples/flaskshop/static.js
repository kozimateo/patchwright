const params = new URLSearchParams(location.search);
document.getElementById("greet").innerHTML = "Hello " + params.get("name");
const { exec } = require("child_process");
function convert(file) { exec(`convert ${file} out.png`); }
function run(code) { return eval(code); }

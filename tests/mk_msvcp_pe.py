import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
import mkpe

out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
os.makedirs(out_dir, exist_ok=True)

path = os.path.join(out_dir, "msvcp_app.exe")
data = mkpe.make_pe("msvcp_app.exe", [
    ("MSVCP140.dll", [
        ("?uflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ", None),
        ("?underflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ", None),
    ]),
])
with open(path, "wb") as f:
    f.write(data)
print("wrote", path, len(data), "bytes")
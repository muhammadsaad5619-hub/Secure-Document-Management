"""
run.py  --  [Member B: Auth, UI & Integration]

Start the application:   python run.py   ->  http://127.0.0.1:5000

It binds to 127.0.0.1 only, so the demo is not reachable from the network.
debug stays OFF: Flask's debugger allows code execution and must never be
enabled on anything that holds keys.
"""
from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

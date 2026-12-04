import queue
import threading
import tkinter as tk
from tkinter import ttk
from config.settings import AUDIT_LOG_PATH, CLOUD_BACKEND_PORT, VULN_APP_PORT, WAF_PORT
from simulator.attack_scenarios import ScenarioResult, run_full_suite, run_single_case


class FirewallSimulatorGUI:
    """Interfaz gráfica con consola integrada estilo terminal para simular y probar el WAF."""

    def __init__(self, root: tk.Tk, ui_queue: queue.Queue):
        self.root = root
        self.ui_queue = ui_queue
        self.root.title("Simulador Firewall / WAF Anti-SSRF — Caso Capital One (Python)")
        self.root.geometry("1120x720")
        self.root.minsize(960, 620)

        self._build_layout()
        self._poll_queue()

    def _build_layout(self):
        # Encabezado
        header = ttk.Frame(self.root, padding=(12, 10))
        header.pack(fill=tk.X)

        ttk.Label(
            header,
            text="Simulador de Mitigación SSRF & Metadatos Cloud (WAF Proxy)",
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor=tk.W)

        ttk.Label(
            header,
            text=(
                f"Servicios activos: WAF Proxy :{WAF_PORT}  |  "
                f"App Vulnerable :{VULN_APP_PORT}  |  Cloud IMDS/S3 :{CLOUD_BACKEND_PORT}  |  "
                f"Log: {AUDIT_LOG_PATH.name}"
            ),
            font=("Segoe UI", 9),
        ).pack(anchor=tk.W, pady=(2, 0))

        # Panel de controles / escenarios de prueba
        controls = ttk.LabelFrame(self.root, text="Escenarios de Simulación y Pruebas", padding=10)
        controls.pack(fill=tk.X, padx=12, pady=(0, 8))

        buttons = [
            ("Ejecutar TODO (CP-00 a CP-05)", lambda: self._launch_worker(run_full_suite)),
            ("CP-00: SSRF Sin Firewall", lambda: self._launch_worker(run_single_case, "CP-00")),
            ("CP-01: Tráfico Legítimo", lambda: self._launch_worker(run_single_case, "CP-01")),
            ("CP-02: SSRF Bloqueado", lambda: self._launch_worker(run_single_case, "CP-02")),
            ("CP-03: Doble Encode", lambda: self._launch_worker(run_single_case, "CP-03")),
            ("CP-04: Lista Blanca", lambda: self._launch_worker(run_single_case, "CP-04")),
            ("CP-05: Rate Limit", lambda: self._launch_worker(run_single_case, "CP-05")),
            ("Limpiar Consola", self._clear_console),
        ]

        for idx, (label, cmd) in enumerate(buttons):
            btn = ttk.Button(controls, text=label, command=cmd)
            btn.grid(row=idx // 4, column=idx % 4, padx=5, pady=4, sticky="ew")

        for col in range(4):
            controls.columnconfigure(col, weight=1)

        # Panel dividido: Arriba tabla de resultados, Abajo terminal integrada
        split = ttk.PanedWindow(self.root, orient=tk.VERTICAL)
        split.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        # Tabla resumen de pruebas
        table_frame = ttk.LabelFrame(split, text="Resultados de Pruebas (Evidencia para Sección 7.6)", padding=6)
        columns = ("caso", "escenario", "estado_http", "resultado", "detalle")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=7)
        self.tree.heading("caso", text="ID")
        self.tree.heading("escenario", text="Escenario Evaluado")
        self.tree.heading("estado_http", text="HTTP")
        self.tree.heading("resultado", text="Resultado")
        self.tree.heading("detalle", text="Respuesta / Motivo")

        self.tree.column("caso", width=70, anchor=tk.CENTER)
        self.tree.column("escenario", width=310)
        self.tree.column("estado_http", width=95, anchor=tk.CENTER)
        self.tree.column("resultado", width=185, anchor=tk.CENTER)
        self.tree.column("detalle", width=420)

        scrollbar_y = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar_y.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
        split.add(table_frame, weight=2)

        # Consola integrada estilo terminal
        term_frame = ttk.LabelFrame(split, text="Terminal Integrada (Salida de Servicios, WAF y Pruebas)", padding=6)
        self.console = tk.Text(
            term_frame,
            bg="#0e1116",
            fg="#e6edf3",
            insertbackground="#e6edf3",
            font=("Consolas", 10),
            wrap=tk.WORD,
            state=tk.DISABLED,
        )
        self.console.tag_config("BLOCK", foreground="#ff6b6b")
        self.console.tag_config("VULN-SSRF", foreground="#ff9f43")
        self.console.tag_config("EXPOSED", foreground="#ff9f43")
        self.console.tag_config("ALLOW", foreground="#2ed573")
        self.console.tag_config("INFO", foreground="#70a1ff")

        term_scroll = ttk.Scrollbar(term_frame, orient=tk.VERTICAL, command=self.console.yview)
        self.console.configure(yscrollcommand=term_scroll.set)
        self.console.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        term_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        split.add(term_frame, weight=4)

    def _launch_worker(self, target_fn, *args):
        threading.Thread(target=target_fn, args=(*args, self.ui_queue), daemon=True).start()

    def _append_terminal(self, line: str, tag: str | None = None):
        self.console.configure(state=tk.NORMAL)
        if tag and tag in ("BLOCK", "VULN-SSRF", "EXPOSED", "ALLOW", "INFO"):
            self.console.insert(tk.END, line + "\n", tag)
        else:
            self.console.insert(tk.END, line + "\n")
        self.console.see(tk.END)
        self.console.configure(state=tk.DISABLED)

    def _add_result_row(self, res: ScenarioResult):
        self.tree.insert(
            "",
            tk.END,
            values=(res.case_id, res.title, res.http_status, res.outcome, res.snippet),
        )

    def _clear_console(self):
        self.console.configure(state=tk.NORMAL)
        self.console.delete("1.0", tk.END)
        self.console.configure(state=tk.DISABLED)

    def _poll_queue(self):
        try:
            while True:
                kind, payload, tag = self.ui_queue.get_nowait()
                if kind == "terminal":
                    self._append_terminal(payload, tag)
                elif kind == "result":
                    self._add_result_row(payload)
        except queue.Empty:
            pass
        self.root.after(80, self._poll_queue)
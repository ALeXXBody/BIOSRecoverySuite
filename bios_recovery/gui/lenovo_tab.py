"""Lenovo unlock tab: UEFIPatch pattern patches + DXE driver replacement.

Implements the community-proven workflow for supervisor-password removal and
advanced-menu/whitelist unlocking on Lenovo machines:

  * dry-run scan of the UEFIPatch-format registry (digmorepaka & co.)
  * targeted pattern patching (advanced menu, WLAN/WWAN whitelist, tamper fix)
  * DXE driver replacement from the derived/autopatch registry (badcaps flow)
"""

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from bios_recovery.core.rebuild_verify import describe, verify_rebuild
from bios_recovery.gui.outputs import confirm_overwrite, derived_path
from bios_recovery.platforms.intel.me.thinkshield_unlock import (
    apply_unlock_patch,
    clear_svp_state,
    decode_logon_request,
)
from bios_recovery.platforms.intel.uefi_patcher import UEFIPatcher, UEFIPatchError

MEC17XX_PATCH_GROUPS = ["mec17xx_accept_any_unlock_code", "xx40_plus_tamper_fix"]


def _run_inline(task, on_done, button=None):
    on_done(task())


class LenovoTab(QWidget):
    """Apply community Lenovo unlock patches to a firmware dump."""

    def __init__(self, parent=None, run_task=None):
        super().__init__(parent)
        self._run_task = run_task or _run_inline
        self.patcher = UEFIPatcher()
        self.current_dump = None
        self._scan_results = {}
        self._dxe_entries = []
        self._decode_key_path = None  # remembered by Step 1, used by Step 3
        self._build()
        self._reload_dxe_registry()

    def _build(self):
        from PySide6.QtGui import QFont

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 8)
        root.setSpacing(10)

        # ---- header ---------------------------------------------------
        title = QLabel(
            "<b>Supervisor Password Unlock</b> — ThinkPad MEC17xx machines "
            "(X13 Gen4 / T14 Gen3+ / P14s+P16s Gen3+ / T16 Gen2). "
            "All steps are offline."
        )
        title.setWordWrap(True)
        root.addWidget(title)

        self.file_label = QLabel("No dump loaded — open one via File > Open")
        self.file_label.setStyleSheet("color: #888;")
        root.addWidget(self.file_label)

        # scrollable body so small windows still show every step
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setSpacing(10)

        bold = QFont()
        bold.setBold(True)

        # ---- generation sub-tabs --------------------------------------
        self.chip_tabs = QTabWidget()
        layout.addWidget(self.chip_tabs)

        mec_tab = QWidget()
        steps_layout = QVBoxLayout(mec_tab)
        steps_layout.setSpacing(10)

        # ---- STEP 1 ---------------------------------------------------
        s1 = QGroupBox("Step 1 — Prepare the unlock image")
        s1l = QVBoxLayout(s1)
        s1l.addWidget(QLabel(
            "Builds the patched BIOS image from the loaded dump."
        ))
        self.svp_flag_chk = QCheckBox(
            "Also clear the SVP-installed flag (LenovoSecurityConfig) — extra "
            "step, not needed by the proven flow"
        )
        self.svp_flag_chk.setChecked(False)
        s1l.addWidget(self.svp_flag_chk)
        row1 = QHBoxLayout()
        self.thinkshield_btn = QPushButton("Prepare Unlock Image")
        self.thinkshield_btn.clicked.connect(self.apply_thinkshield)
        row1.addWidget(self.thinkshield_btn)
        row1.addStretch(1)
        s1l.addLayout(row1)
        self.out_label = QLabel("")
        self.out_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.out_label.setWordWrap(True)
        self.out_label.setStyleSheet("color: #2e7d32;")
        s1l.addWidget(self.out_label)
        steps_layout.addWidget(s1)

        # ---- STEP 2 ---------------------------------------------------
        s2 = QGroupBox("Step 2 — Flash it and get the first request")
        s2l = QVBoxLayout(s2)
        s2l.addWidget(QLabel(
            "☐  Flash the image to the chip (verify each read-back)\n"
            "☐  Plug the U1 key in BEFORE power-on\n"
            "☐  Power on → POST error 0177 appears (expected)\n"
            "☐  The first QR screen appears: 'Certificate-based Authentication'\n"
            "☐  Click 'click here' → text view → 'Save to File' →\n"
            "     LogonRequest.txt is written to the U1 stick"
        ))
        steps_layout.addWidget(s2)

        # ---- STEP 3 ---------------------------------------------------
        s3 = QGroupBox("Step 3 — Decode the unlock code")
        s3l = QVBoxLayout(s3)

        dec_row = QHBoxLayout()
        self.decode_btn = QPushButton("Open Request File & Decode…")
        self.decode_btn.setToolTip(
            "Accepts LogonRequest.txt and ResetRequest.txt from the U1 stick."
        )
        self.decode_btn.clicked.connect(self.decode_logon_request_ui)
        dec_row.addWidget(self.decode_btn)
        dec_row.addStretch(1)
        s3l.addLayout(dec_row)

        self.code_display = QLineEdit()
        f = QFont("Monospace")
        f.setPointSize(16)
        f.setBold(True)
        self.code_display.setFont(f)
        self.code_display.setReadOnly(True)
        self.code_display.setAlignment(Qt.AlignCenter)
        self.code_display.setPlaceholderText("———— ———— ———— ————")
        self.code_display.setMinimumHeight(44)
        s3l.addWidget(self.code_display)

        self.code_note = QLabel(
            "The request and code regenerate on every boot. Decode the file you\n"
            "just saved, then type the code immediately — do not reboot in between,\n"
            "and keep the U1 key plugged in while entering it."
        )
        self.code_note.setWordWrap(True)
        self.code_note.setStyleSheet("color: #888;")
        s3l.addWidget(self.code_note)
        steps_layout.addWidget(s3)

        # ---- STEP 4 ---------------------------------------------------
        s4 = QGroupBox("Step 4 — Second request and the finish")
        s4l = QVBoxLayout(s4)
        s4l.addWidget(QLabel(
            "☐  Type the code WITH THE U1 KEY PLUGGED IN (without it the\n"
            "     machine fails with 'SVP error' and self-heals)\n"
            "☐  BIOS setup opens → Settings → Certificate-based\n"
            "     Authentication → the second QR screen appears\n"
            "☐  Click 'click here' → 'Save to File' → ResetRequest.txt is\n"
            "     written to the U1 stick\n"
            "☐  Decode it with the same Step 3 button, type the code\n"
            "☐  The U1 Maintenance Utilities menu opens → Initialize EEPROM\n"
            "     (wipes the SVP and the machine identity)\n"
            "☐  Restore the identity: SN + MTM (C0 = 1S + 10-char MTM +\n"
            "     8-char SN), board SN (B0), UUID, Brand name\n"
            "☐  Set your own supervisor password → restart → remove it\n"
            "     (this clears POST error 0177)"
        ))
        steps_layout.addWidget(s4)
        steps_layout.addStretch(1)
        self.chip_tabs.addTab(mec_tab, "MEC17xx")

        # ---- MEC15xx/16xx tab: the badcaps AUTO-PATCHER flow ------------
        # (Knucklegrumble, badcaps thread 65996 — supervisor-password bypass
        #  for Lenovo machines up to the 8th generation: 2 patched DXE
        #  drivers + clean NVRAM volume, one-time bypass, then original
        #  image back and factory defaults)
        mec15_tab = QWidget()
        m15_layout = QVBoxLayout(mec15_tab)
        m15_layout.setSpacing(10)
        m15_title = QLabel(
            "<b>Auto-Patcher flow — Lenovo machines up to 8th gen</b> "
            "(xx40–xx80: T460–T480, X240–X280, X1C6, P50s/P51/P52 …)"
        )
        m15_title.setWordWrap(True)
        m15_layout.addWidget(m15_title)

        a1 = QGroupBox("Step 1 — Prepare the autopatched image")
        a1l = QVBoxLayout(a1)
        a1l.addWidget(QLabel(
            "Injects the two patched DXE drivers (BootOption +\n"
            "LenovoTranslateService) and replaces the NVRAM volume with a\n"
            "clean copy. Based on Knucklegrumble's autopatcher (badcaps\n"
            "thread 65996). Verify your dump with a second read first."
        ))
        self.autopatch_consent = QCheckBox(
            "I understand driver replacement modifies critical firmware code"
        )
        self.autopatch_consent.setChecked(False)
        a1l.addWidget(self.autopatch_consent)
        a1row = QHBoxLayout()
        self.autopatch_btn = QPushButton("Run Full Autopatch")
        self.autopatch_btn.clicked.connect(self.run_full_autopatch)
        a1row.addWidget(self.autopatch_btn)
        a1row.addStretch(1)
        a1l.addLayout(a1row)
        self.autopatch_out_label = QLabel("")
        self.autopatch_out_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.autopatch_out_label.setWordWrap(True)
        self.autopatch_out_label.setStyleSheet("color: #2e7d32;")
        a1l.addWidget(self.autopatch_out_label)
        m15_layout.addWidget(a1)

        a2 = QGroupBox("Step 2 — Flash the PATCHED image and do the bypass")
        a2l = QVBoxLayout(a2)
        a2l.addWidget(QLabel(
            "☐  Flash the autopatched image (verify each read-back)\n"
            "☐  Boot (you may have to: hold the anti-tamper switch with\n"
            "     tape the whole time, and/or remove the disk if locked)\n"
            "☐  Press ENTER / F1 to enter BIOS settings\n"
            "☐  Enter any character when asked for Supervisor Password\n"
            "☐  Press ENTER when it shows Hardware ID\n"
            "☐  Press SPACE twice when asked\n"
            "☐  Turn the machine off"
        ))
        m15_layout.addWidget(a2)

        a3 = QGroupBox("Step 3 — Restore the original BIOS")
        a3l = QVBoxLayout(a3)
        a3l.addWidget(QLabel(
            "☐  Flash the ORIGINAL dump back (the one you saved before\n"
            "     patching — it is the only way back if anything went wrong)"
        ))
        m15_layout.addWidget(a3)

        a4 = QGroupBox("Step 4 — Reset BIOS settings to factory default")
        a4l = QVBoxLayout(a4)
        a4l.addWidget(QLabel(
            "☐  Boot and enter BIOS: the supervisor password is gone\n"
            "☐  Load setup defaults (F9) and save (F10)"
        ))
        m15_layout.addWidget(a4)
        m15_layout.addStretch(1)
        self.chip_tabs.addTab(mec15_tab, "MEC15xx/16xx")

        # ---- Nuvoton info tab -----------------------------------------
        nuv_tab = QWidget()
        nuv_layout = QVBoxLayout(nuv_tab)
        nuv_layout.setSpacing(10)
        nuv_title = QLabel(
            "<b>Nuvoton ECs (NPCE288 / NPCE388 — e.g. X390 / X13 Gen 1–3 era)</b>"
        )
        nuv_title.setWordWrap(True)
        nuv_layout.addWidget(nuv_title)
        b1 = QGroupBox("About")
        b1l = QVBoxLayout(b1)
        b1l.addWidget(QLabel(
            "These machines use a Nuvoton EC instead of a Microchip MEC.\n"
            "The supervisor password data lives in the Nuvoton EC and is\n"
            "handled with a hardware programmer (SVOD4 / equivalent) per the\n"
            "community procedure, followed by the same maintenance-utility\n"
            "identity restore. A Nuvoton guide in the same Step 1–4 shape\n"
            "will be added here."
        ))
        nuv_layout.addWidget(b1)
        b2 = QGroupBox("Machine-side steps (same as the MEC17xx flow)")
        b2l = QVBoxLayout(b2)
        b2l.addWidget(QLabel(
            "☐  Identity restore (SN / MTM / board SN / UUID / Brand name)\n"
            "     — same maintenance utilities menus\n"
            "☐  Request decoding — same button and key handling as Step 3"
        ))
        nuv_layout.addWidget(b2)
        nuv_layout.addStretch(1)
        self.chip_tabs.addTab(nuv_tab, "Nuvoton")

        # ---- log ------------------------------------------------------
        log_group = QGroupBox("Log")
        lg = QVBoxLayout(log_group)
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(140)
        lg.addWidget(self.log_text)
        layout.addWidget(log_group)

        # ---- advanced tools (own sub-tab: pattern patches and DXE
        #      replacement serve multiple EC generations, not only MEC17xx) --
        adv_tab = QWidget()
        adv = QVBoxLayout(adv_tab)
        adv.setContentsMargins(0, 4, 0, 0)

        # detection
        self.detect_btn = QPushButton("Detect Lenovo Features")
        self.detect_btn.clicked.connect(self.run_detect)
        adv.addWidget(self.detect_btn)
        self.detect_text = QPlainTextEdit()
        self.detect_text.setReadOnly(True)
        self.detect_text.setMaximumHeight(110)
        adv.addWidget(self.detect_text)

        # standalone SVP flag clear
        adv_row = QHBoxLayout()
        self.svpclear_btn = QPushButton("Clear SVP State Flag Only")
        self.svpclear_btn.setToolTip(
            "Flips the SVP-installed flag in LenovoSecurityConfig without the\n"
            "certificate set. Diagnostic helper; the full Step 1 patch includes it."
        )
        self.svpclear_btn.clicked.connect(self.apply_svp_clear)
        adv_row.addWidget(self.svpclear_btn)
        adv_row.addStretch(1)
        adv.addLayout(adv_row)

        # experimental body patch
        self.body_patch_chk = QCheckBox(
            "Experimental: also patch the BIOS body to accept any code "
            "(some machines refuse to boot a modified body — own risk)"
        )
        self.body_patch_chk.setChecked(False)
        adv.addWidget(self.body_patch_chk)
        self.body_chain_btn = QPushButton("Experimental: NVRAM + body patch + verify")
        self.body_chain_btn.setEnabled(False)
        self.body_chain_btn.clicked.connect(self.prepare_mec17xx_unlock)
        self.body_patch_chk.toggled.connect(self.body_chain_btn.setEnabled)
        adv.addWidget(self.body_chain_btn)

        # pattern patch groups
        pattern_group = QGroupBox("UEFIPatch Groups (dry-run scan first)")
        pg_layout = QVBoxLayout(pattern_group)
        scan_row = QHBoxLayout()
        self.scan_btn = QPushButton("Scan (Dry Run)")
        self.scan_btn.clicked.connect(self.run_scan)
        scan_row.addWidget(self.scan_btn)
        scan_row.addStretch(1)
        pg_layout.addLayout(scan_row)
        self.groups_table = QTableWidget(0, 5)
        self.groups_table.setHorizontalHeaderLabels(
            ["Apply", "Group", "Matches", "Models", "Description"]
        )
        self.groups_table.setColumnWidth(0, 50)
        self.groups_table.setColumnWidth(2, 70)
        self.groups_table.setMaximumHeight(140)
        pg_layout.addWidget(self.groups_table)
        apply_row = QHBoxLayout()
        self.apply_btn = QPushButton("Apply Selected Pattern Patches")
        self.apply_btn.clicked.connect(self.apply_patches)
        apply_row.addWidget(self.apply_btn)
        apply_row.addStretch(1)
        pg_layout.addLayout(apply_row)
        pg_layout.addWidget(QLabel(
            "Patches apply only where their byte patterns are found. "
            "Verify your dump against a second read before flashing."
        ))
        adv.addWidget(pattern_group)

        # DXE driver replacement
        dxe_group = QGroupBox("DXE Driver Replacement (autopatch binaries)")
        dxe_layout = QVBoxLayout(dxe_group)
        self.dxe_table = QTableWidget(0, 5)
        self.dxe_table.setHorizontalHeaderLabels(
            ["Apply", "Key", "Target GUID", "Verified", "Binary"]
        )
        self.dxe_table.setMaximumHeight(140)
        dxe_layout.addWidget(self.dxe_table)
        dxe_btn_row = QHBoxLayout()
        self.dxe_apply_btn = QPushButton("Apply Selected DXE Replacements")
        self.dxe_apply_btn.clicked.connect(self.apply_dxe)
        dxe_btn_row.addWidget(self.dxe_apply_btn)
        self.derive_btn = QPushButton("Derive From Pair (original + patched)...")
        self.derive_btn.clicked.connect(self.derive_from_pair)
        dxe_btn_row.addWidget(self.derive_btn)
        dxe_btn_row.addStretch(1)
        dxe_layout.addLayout(dxe_btn_row)
        self.dxe_consent = QCheckBox(
            "I understand driver replacement modifies critical firmware code"
        )
        dxe_layout.addWidget(self.dxe_consent)
        adv.addWidget(dxe_group)
        adv.addStretch(1)
        self.chip_tabs.addTab(adv_tab, "Advanced tools")

        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(body)
        root.addWidget(scroll)

    # ------------------------------------------------------------------

    # ------------------------------------------------------------------

    def set_file(self, path: str):
        self.current_dump = path
        self._clear_scan()
        self.file_label.setText(f"Loaded: {path}")
        self.file_label.setStyleSheet("color: #2e7d32;")
        self._log(f"Loaded {path}")

    def _clear_scan(self):
        """Results belong to one file. A new file, or a failed scan, must not leave old ones."""
        self._scan_results = {}
        self.groups_table.setRowCount(0)

    def _log(self, text: str):
        self.log_text.appendPlainText(text)

    def _require_file(self) -> bool:
        if not self.current_dump or not os.path.exists(self.current_dump):
            QMessageBox.warning(self, "No File", "Open a BIOS dump first.")
            return False
        return True

    # ---- detection -----------------------------------------------------

    def run_detect(self):
        if not self._require_file():
            return

        def task():
            det = self.patcher.detect_lenovo(self.current_dump)
            try:
                diag = self.patcher.diagnose_svp_storage(self.current_dump)
            except Exception as e:  # diagnosis must never break detection
                diag = {"location": "unknown", "message": f"diagnosis failed: {e}"}
            return det, diag

        self._run_task(task, self._detect_done, button=self.detect_btn)

    def _detect_done(self, result):
        det, diag = result
        lines = []
        lines.append(f"Lenovo firmware detected: {'YES' if det['is_lenovo'] else 'no'}")
        ce = det["ce_backdoor"]
        if ce["guid_hits"] or ce["string_hits"]:
            lines.append(
                f"cE! runtime backdoor: {len(ce['guid_hits'])} GUID hit(s), "
                f"{len(ce['string_hits'])} string hit(s) -> the H2O runtime "
                "unlocker method applies to this machine"
            )
        else:
            lines.append(f"Supervisor password storage: {diag['message']}")
        if det["tamper_marker"] is not None:
            lines.append(
                f"LNVBBSEC tamper flag present at 0x{det['tamper_marker']:X} "
                "(tamper-fix patch group is relevant)"
            )
        elif det["tamper_already_patched"]:
            lines.append("LNVBBSEC tamper flag: already patched (FF)")
        for d in det["drivers"]:
            lines.append(
                f"driver: {d['name']} (ascii x{d['ascii_hits']}, utf16 x{d['utf16_hits']})"
            )
        self.detect_text.setPlainText("\n".join(lines) or "No Lenovo markers found.")

    # ---- ThinkShield MEC17xx unlock ------------------------------------

    def apply_thinkshield(self):
        if not self._require_file():
            return
        out = derived_path(self.current_dump, "_unlock_ready.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump
        include_flag_clear = self.svp_flag_chk.isChecked()

        def task():
            step1 = out + ".thinkshield"
            try:
                r1 = apply_unlock_patch(path, step1)
                if r1.status != "success":
                    return {"error": f"ThinkShield patch failed: {r1.status}", "msgs": r1.messages}
                if not include_flag_clear:
                    # deliver the exact hardware-proven pattern, nothing else
                    os.replace(step1, out)
                    return {"think": r1, "svp": None, "output": out}
                r2 = clear_svp_state(step1, out)
                if r2.status != "success":
                    # SVP flag clear is optional; deliver the ThinkShield-only image
                    os.replace(step1, out)
                return {"think": r1, "svp": r2 if r2.status == "success" else None,
                        "output": out}
            finally:
                if os.path.exists(step1):
                    os.remove(step1)

        self._run_task(task, self._thinkshield_done, button=self.thinkshield_btn)

    def apply_svp_clear(self):
        if not self._require_file():
            return
        out = derived_path(self.current_dump, "_svpclear.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump

        def task():
            return clear_svp_state(path, out)

        self._run_task(task, self._svpclear_done, button=self.svpclear_btn)

    def _svpclear_done(self, report):
        if report.status not in ("success", "already_patched"):
            msgs = "\n".join(f"  {m}" for m in report.messages)
            QMessageBox.critical(
                self, "SVP State Clear Failed", f"Status: {report.status}\n{msgs}"
            )
            return
        self._log(f"SVP state clear -> {report.output_path} ({report.status})")
        for m in report.messages:
            self._log(f"  {m}")
        QMessageBox.information(
            self,
            "SVP State Cleared",
            f"Output: {report.output_path}\n\n"
            "Flash the chip, boot, and press F1: Setup should open without a\n"
            "password prompt. Check SN/MTM/UUID in Setup and restore them\n"
            "with U1 only if they were cleared.",
        )

    def _thinkshield_done(self, result):
        if "error" in result:
            msgs = "\n".join(f"  {m}" for m in result.get("msgs", []))
            QMessageBox.critical(
                self,
                "ThinkShield Patch Failed",
                f"{result['error']}\n{msgs}",
            )
            self._log(f"ThinkShield patch failed: {result['error']}")
            return
        out = result.get("output")
        self._log(f"Unlock image prepared -> {out}")
        for m in result["think"].messages:
            self._log(f"  {m}")
        svp = result.get("svp")
        if svp is not None:
            for m in svp.messages:
                self._log(f"  {m}")
        else:
            self._log("  SVP flag clear: no live LenovoSecurityConfig record; "
                      "image kept ThinkShield-only")
        if result.get("step1_kept"):
            self._log("  SVP flag clear skipped; delivering the ThinkShield-only image")
        # The decode key is remembered internally and used automatically by
        # Step 3 — the user never needs to handle it.
        key_path = os.path.splitext(out)[0] + "_cert_private_key.pem"
        self._decode_key_path = key_path if os.path.exists(key_path) else None
        self.out_label.setText(f"Image: {out}")
        QMessageBox.information(
            self,
            "Unlock Image Ready",
            f"Image: {out}\n\n"
            "Flash it, then continue with Step 2 on this page.\n"
            "Keep the original dump: re-flashing it restores the machine\n"
            "to its previous state at any time.",
        )

    def decode_logon_request_ui(self):
        req_path, _ = QFileDialog.getOpenFileName(
            self,
            "Request file from the U1 stick (LogonRequest.txt or ResetRequest.txt)",
            "",
            "Text (*.txt);;All Files (*)",
        )
        if not req_path:
            return

        # Resolve the decode key automatically: remembered from Step 1, or
        # derived from the naming convention next to the prepared image.
        key_path = self._decode_key_path
        if not key_path or not os.path.exists(key_path):
            if self.current_dump:
                derived_image = derived_path(self.current_dump, "_unlock_ready.bin")
                candidate = os.path.splitext(derived_image)[0] + "_cert_private_key.pem"
                if os.path.exists(candidate):
                    key_path = candidate
        if not key_path:
            self._log("Decode key not found automatically — asking for it")
            key_path, _ = QFileDialog.getOpenFileName(
                self,
                "Decode key (saved next to the unlock image when it was prepared)",
                "",
                "PEM (*.pem);;All Files (*)",
            )
            if not key_path:
                return
        self._decode_key_path = key_path

        def task():
            with open(req_path, "rb") as f:
                req = f.read()
            with open(key_path, "rb") as f:
                key = f.read()
            return decode_logon_request(req, key)

        def done(code):
            grouped = " ".join(code[i : i + 4] for i in range(0, len(code), 4))
            self.code_display.setText(grouped)
            self.copy_btn.setEnabled(True)
            self._log(f"Unlock code decoded from {os.path.basename(req_path)}: {grouped}")
            QMessageBox.information(
                self,
                "Unlock Code",
                f"{grouped}\n\n"
                "Type this code on the machine's unlock screen within the\n"
                "2-hour window shown there, WITHOUT rebooting in between\n"
                "(the request and code regenerate on every boot).\n"
                "Keep the U1 key plugged in while entering it.",
            )

        self._run_task(task, done, button=self.decode_btn)

    def prepare_mec17xx_unlock(self):
        """Experimental: ThinkShield patch + BIOS-body patches + verify."""
        if not self._require_file():
            return
        out = derived_path(self.current_dump, "_unlock_ready.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump

        def task():
            step1 = out + ".thinkshield"
            try:
                r1 = apply_unlock_patch(path, step1)
                if r1.status != "success":
                    return {"error": f"ThinkShield patch failed: {r1.status}", "msgs": r1.messages}
                rep = self.patcher.apply(
                    step1, out, group_keys=MEC17XX_PATCH_GROUPS
                )
                if not rep.get("output_path"):
                    return {
                        "error": "the accept-any patch found no targets (unsupported build?)",
                        "msgs": rep.get("messages", []),
                    }
                vr = verify_rebuild(path, out, allow=("bios", "me"))
                return {"think": r1, "patches": rep, "verify": vr, "output": out}
            finally:
                if os.path.exists(step1):
                    os.remove(step1)

        self._run_task(task, self._mec17xx_done, button=self.mec17xx_btn)

    def _mec17xx_done(self, result):
        if "error" in result:
            for m in result.get("msgs", []):
                self._log(f"  {m}")
            QMessageBox.critical(self, "MEC17xx Unlock Failed", result["error"])
            return
        vr = result["verify"]
        out = result["output"]
        self._log(f"MEC17xx unlock prepared -> {out}")
        for m in result["think"].messages:
            self._log(f"  {m}")
        for msg in result["patches"].get("messages", []):
            self._log(f"  {msg}")
        for line in describe(vr):
            self._log(f"  {line}")
        if not vr.accepted:
            try:
                os.remove(out)
            except OSError:
                pass
            QMessageBox.critical(
                self,
                "Region Check Refused",
                "The rebuilt image failed the region check (changes outside the\n"
                "allowed regions). The output file was deleted; nothing to flash.",
            )
            return
        QMessageBox.information(
            self,
            "Unlock Image Ready",
            f"Output: {out}\n\n"
            "Bench procedure (all offline):\n"
            "1. Flash the chip from this image (verify each read-back).\n"
            "2. Boot: POST 0177 is expected.\n"
            "3. Power off, boot with the U1 dongle.\n"
            "4. On the QR/unlock screen press Enter (any input is accepted).\n"
            "5. Restore SN/MTM/UUID with the U1 tool.\n\n"
            "Keep the original dump: re-flashing it restores the machine\n"
            "to its previous state at any time.",
        )

    # ---- pattern patches -------------------------------------------------

    def run_scan(self):
        if not self._require_file():
            return
        self._clear_scan()
        self._run_task(
            lambda: self.patcher.scan(self.current_dump),
            self._scan_done,
            button=self.scan_btn,
        )

    def _scan_done(self, results):
        self._scan_results = results
        for i, g in enumerate(self.patcher.groups):
            self.groups_table.insertRow(i)
            chk = QTableWidgetItem()
            chk.setFlags(chk.flags() | Qt.ItemIsUserCheckable)
            chk.setCheckState(
                Qt.Checked if self._scan_results[g["key"]]["matches"] else Qt.Unchecked
            )
            self.groups_table.setItem(i, 0, chk)
            self.groups_table.setItem(i, 1, QTableWidgetItem(g["key"]))
            self.groups_table.setItem(
                i, 2, QTableWidgetItem(str(self._scan_results[g["key"]]["matches"]))
            )
            self.groups_table.setItem(i, 3, QTableWidgetItem(g["models"]))
            self.groups_table.setItem(i, 4, QTableWidgetItem(g["desc"]))
        total = sum(r["matches"] for r in self._scan_results.values())
        self._log(
            f"Scan complete: {total} pattern match(es) across {len(self._scan_results)} groups."
        )

    def _selected_groups(self):
        sel = []
        for i in range(self.groups_table.rowCount()):
            item = self.groups_table.item(i, 0)
            if item and item.checkState() == Qt.Checked:
                sel.append(self.groups_table.item(i, 1).text())
        return sel

    def apply_patches(self):
        if not self._require_file():
            return
        sel = self._selected_groups()
        if not sel:
            QMessageBox.information(
                self, "Nothing Selected", "Tick at least one patch group (run a scan first)."
            )
            return
        out = derived_path(self.current_dump, "_patched.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump

        def task():
            try:
                return self.patcher.apply(path, out, group_keys=sel)
            except UEFIPatchError as e:
                return {"error": str(e)}

        self._run_task(task, self._patches_done, button=self.apply_btn)

    def _patches_done(self, report):
        if "error" in report:
            QMessageBox.critical(self, "Patch Failed", report["error"])
            return
        if not report.get("output_path"):
            self._log("Nothing written: no pattern patch changed the image.")
            for msg in report["messages"]:
                self._log(f"  {msg}")
            QMessageBox.warning(
                self,
                "Nothing Applied",
                "No pattern patch changed the image, so no file was written.",
            )
            return
        out = report["output_path"]
        self._log(f"Applied {report['matches_total']} patch(es) -> {out}")
        for msg in report["messages"]:
            self._log(f"  {msg}")
        QMessageBox.information(
            self,
            "Patches Applied",
            f"{report['matches_total']} pattern patch(es) applied.\n\nOutput: {out}\n\n"
            "Remember: flash the patched image, boot, clear the password/settings,\n"
            "then flash the ORIGINAL image back (autopatch flow).",
        )

    # ---- DXE driver replacement -------------------------------------------

    def _reload_dxe_registry(self):
        self._dxe_entries = self.patcher.load_dxe_replacements()
        self.dxe_table.setRowCount(0)
        for i, e in enumerate(self._dxe_entries):
            self.dxe_table.insertRow(i)
            chk = QTableWidgetItem()
            chk.setFlags(chk.flags() | Qt.ItemIsUserCheckable)
            chk.setCheckState(Qt.Unchecked)
            self.dxe_table.setItem(i, 0, chk)
            bin_path = self.patcher.dxe_binary_path(e["file"])
            missing = "" if os.path.exists(bin_path) else "  [binary missing]"
            self.dxe_table.setItem(i, 1, QTableWidgetItem(e["key"] + missing))
            self.dxe_table.setItem(i, 2, QTableWidgetItem(e["target_guid"]))
            self.dxe_table.setItem(i, 3, QTableWidgetItem("Yes" if e["verified"] else "No"))
            self.dxe_table.setItem(i, 4, QTableWidgetItem(e["file"]))

    def _selected_dxe(self):
        sel = []
        for i in range(self.dxe_table.rowCount()):
            item = self.dxe_table.item(i, 0)
            if item and item.checkState() == Qt.Checked:
                sel.append(self._dxe_entries[i])
        return sel

    def apply_dxe(self):
        if not self._require_file():
            return
        if not self.dxe_consent.isChecked():
            QMessageBox.warning(
                self, "Consent Required", "Tick the consent box before replacing drivers."
            )
            return
        sel = self._selected_dxe()
        if not sel:
            QMessageBox.information(
                self, "Nothing Selected", "Tick at least one driver replacement."
            )
            return
        out = derived_path(self.current_dump, "_dxe.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump

        def task():
            return self._apply_dxe_chain(path, out, sel)

        self._run_task(task, self._dxe_done, button=self.dxe_apply_btn)

    def _apply_dxe_chain(self, path, out, sel):
        """Replace each selected driver in turn. Each step reads the previous result."""
        work = path
        applied = []
        log = []
        for e in sel:
            bin_path = self.patcher.dxe_binary_path(e["file"])
            if not os.path.exists(bin_path):
                log.append(f"skip {e['key']}: binary missing ({e['file']})")
                continue
            nxt = out + ".tmp"
            res = self.patcher.replace_ffs_file(work, nxt, e["target_guid"], bin_path)
            if res["success"]:
                os.replace(nxt, out)
                log.append(
                    f"{e['key']}: replaced {e['target_guid']} "
                    f"({res['old_size']} -> {res['new_size']} bytes)"
                )
                work = out
                applied.append(e["key"])
            else:
                log.append(f"{e['key']} FAILED: {res['message']}")
        return {"applied": applied, "output": out if applied else "", "log": log}

    def _dxe_done(self, result):
        for line in result["log"]:
            self._log(line)
        if result["output"]:
            QMessageBox.information(
                self,
                "Drivers Replaced",
                f"{len(result['applied'])} replacement(s) applied.\nOutput: {result['output']}",
            )
        else:
            QMessageBox.warning(
                self, "Nothing Applied", "No replacements were applied; no file was written."
            )

    def run_full_autopatch(self):
        if not self._require_file():
            return
        if not self.autopatch_consent.isChecked():
            QMessageBox.warning(
                self, "Consent Required", "Tick the consent box before running the autopatch."
            )
            return
        out = derived_path(self.current_dump, "_autopatched.bin")
        if not confirm_overwrite(self, out):
            return
        path = self.current_dump

        def task():
            try:
                return self.patcher.run_autopatch(path, out)
            except Exception as e:
                return {"error": str(e)}

        self._run_task(task, self._autopatch_done, button=self.autopatch_btn)

    def _autopatch_done(self, report):
        if "error" in report:
            QMessageBox.critical(self, "Autopatch Failed", report["error"])
            return
        for s in report["steps"]:
            tag = "OK " if s["ok"] else ("SKIP" if s.get("skipped") else "FAIL")
            self._log(f"[{tag}] {s['step']}: {s['message']}")
        if not report.get("output_path"):
            QMessageBox.warning(
                self,
                "Autopatch Not Applied",
                "No step changed the image, so no patched file was written.",
            )
            return
        if not report["success"]:
            QMessageBox.warning(
                self,
                "Autopatch Partly Applied",
                "Some steps failed or were skipped. The patched file below contains only the "
                "steps that succeeded; see the log.\n\n" + report["output_path"],
            )
            return
        self.autopatch_out_label.setText(f"Image: {report['output_path']}")
        QMessageBox.information(
            self,
            "Autopatch Complete",
            f"Image: {report['output_path']}\n\n"
            "Flash it, then continue with Step 2 on this page.",
        )

    def derive_from_pair(self):
        # The loaded file is the original; only the autopatched output is picked.
        orig = self.current_dump
        if not orig:
            QMessageBox.warning(self, "No Original", "Open the original dump first (File > Open).")
            return
        patched, _ = QFileDialog.getOpenFileName(
            self, "Autopatched dump", "", "Binary (*.bin);;All Files (*)"
        )
        if not patched:
            return
        outdir = QFileDialog.getExistingDirectory(self, "Where to store extracted drivers")
        if not outdir:
            return
        self._run_task(
            lambda: self.patcher.derive_replacements(orig, patched, outdir),
            self._derive_done,
            button=self.derive_btn,
        )

    def _derive_done(self, derived):
        if not derived:
            QMessageBox.information(
                self, "No Differences", "No replaced files found between the two dumps."
            )
            return
        try:
            added = self.patcher.add_user_dxe_replacements(derived)
        except OSError as e:
            QMessageBox.critical(
                self,
                "Derive: registry not saved",
                f"The drivers were extracted, but the registry could not be saved:\n{e}",
            )
            return
        self._reload_dxe_registry()
        self._log(
            f"Derived {len(derived)} replacement(s) from the dump pair; "
            f"{len(added)} new registry entr{'y' if len(added) == 1 else 'ies'} saved."
        )

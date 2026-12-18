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
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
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
        self._build()
        self._reload_dxe_registry()

    def _build(self):
        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("Works on the file loaded in the header (File > Open)."))

        # ---- ThinkShield MEC17xx unlock -------------------------------
        ts_group = QGroupBox(
            "ThinkShield MEC17xx Unlock (X13 Gen4 / T14 Gen3+ / P14s+P16s Gen3+ / T16 Gen2)"
        )
        ts_layout = QVBoxLayout(ts_group)
        ts_layout.addWidget(
            QLabel(
                "All offline (hardware-proven on X13 Yoga Gen 4):\n"
                "1. Prepare the unlock image (NVRAM patch; keeps a private decode key)\n"
                "2. Plug the U1 key in BEFORE power-on -> power on -> F1 -> the QR screen\n"
                "   -> 'Save to File' writes LogonRequest.txt to the U1 stick\n"
                "3. Decode Unlock Code with the saved key -> type the 16-digit code\n"
                "   WITH THE STICK PLUGGED IN -> the U1 Maintenance Utilities open:\n"
                "   Initialize EEPROM, restore SN/MTM/UUID + brand name\n"
                "4. Security -> Certificate-based BIOS Authentication -> decode the\n"
                "   Reset Request the same way -> set own password -> restart -> remove it"
            )
        )
        ts_btn_row = QHBoxLayout()
        self.thinkshield_btn = QPushButton("Prepare Unlock Image (recommended)")
        self.thinkshield_btn.clicked.connect(self.apply_thinkshield)
        ts_btn_row.addWidget(self.thinkshield_btn)
        self.decode_btn = QPushButton("Decode Unlock Code from Logon/Reset Request...")
        self.decode_btn.clicked.connect(self.decode_logon_request_ui)
        ts_btn_row.addWidget(self.decode_btn)
        self.svpclear_btn = QPushButton("Clear SVP State Flag Only")
        self.svpclear_btn.clicked.connect(self.apply_svp_clear)
        ts_btn_row.addWidget(self.svpclear_btn)
        ts_btn_row.addStretch(1)
        ts_layout.addLayout(ts_btn_row)

        self.body_patch_chk = QCheckBox(
            "Experimental: also patch the BIOS body to accept any code "
            "(some machines refuse to boot a modified body - test with your own risk)"
        )
        self.body_patch_chk.setChecked(False)
        ts_layout.addWidget(self.body_patch_chk)
        self.body_chain_btn = QPushButton("Experimental: NVRAM + body patch + verify")
        self.body_chain_btn.setEnabled(False)
        self.body_chain_btn.clicked.connect(self.prepare_mec17xx_unlock)
        self.body_patch_chk.toggled.connect(self.body_chain_btn.setEnabled)
        ts_layout.addWidget(self.body_chain_btn)
        layout.addWidget(ts_group)

        # ---- detection -----------------------------------------------
        self.detect_btn = QPushButton("Detect Lenovo Features")
        self.detect_btn.clicked.connect(self.run_detect)
        layout.addWidget(self.detect_btn)

        self.detect_text = QPlainTextEdit()
        self.detect_text.setReadOnly(True)
        self.detect_text.setMaximumHeight(130)
        layout.addWidget(self.detect_text)

        # ---- pattern patch groups ------------------------------------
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
        pg_layout.addWidget(self.groups_table)

        apply_row = QHBoxLayout()
        self.apply_btn = QPushButton("Apply Selected Pattern Patches")
        self.apply_btn.clicked.connect(self.apply_patches)
        apply_row.addWidget(self.apply_btn)
        apply_row.addStretch(1)
        pg_layout.addLayout(apply_row)

        pg_layout.addWidget(
            QLabel(
                "Patches apply only where their byte patterns are found. "
                "Verify your dump against a second read before flashing."
            )
        )
        layout.addWidget(pattern_group)

        # ---- DXE driver replacement ----------------------------------
        dxe_group = QGroupBox("DXE Driver Replacement (autopatch binaries)")
        dxe_layout = QVBoxLayout(dxe_group)

        self.dxe_table = QTableWidget(0, 5)
        self.dxe_table.setHorizontalHeaderLabels(
            ["Apply", "Key", "Target GUID", "Verified", "Binary"]
        )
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

        autopatch_row = QHBoxLayout()
        self.autopatch_btn = QPushButton("Run Full Autopatch (drivers + NVRAM clean)")
        self.autopatch_btn.clicked.connect(self.run_full_autopatch)
        autopatch_row.addWidget(self.autopatch_btn)
        autopatch_row.addStretch(1)
        dxe_layout.addLayout(autopatch_row)
        layout.addWidget(dxe_group)

        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(140)
        layout.addWidget(self.log_text)

    # ------------------------------------------------------------------

    def set_file(self, path: str):
        self.current_dump = path
        self._clear_scan()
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

        def task():
            step1 = out + ".thinkshield"
            try:
                r1 = apply_unlock_patch(path, step1)
                if r1.status != "success":
                    return {"error": f"ThinkShield patch failed: {r1.status}", "msgs": r1.messages}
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
        QMessageBox.information(
            self,
            "Unlock Image Ready",
            f"Output: {out}\n\n"
            "Bench procedure (all offline, hardware-proven):\n"
            "1. Flash the chip from this image (verify each read-back).\n"
            "2. Plug the U1 key in BEFORE power-on, power on, press F1.\n"
            "3. 'Certificate-based Authentication' QR screen: 'Save to File'\n"
            "    writes LogonRequest.txt to the U1 stick - decode it with the\n"
            "    saved key (button above).\n"
            "4. Type the 16-digit code WITH THE STICK PLUGGED IN (without it\n"
            "    the machine fails with 'SVP error' and self-heals).\n"
            "5. The U1 Maintenance Utilities menu opens: Initialize EEPROM\n"
            "    (wipes SVP + machine identity), restore serial/MTM/UUID +\n"
            "    brand name (C0 entry = 1S + 10-char MTM + 8-char SN).\n"
            "6. Security -> Certificate-based BIOS Authentication -> decode\n"
            "    the Reset Request the same way -> set own supervisor\n"
            "    password -> restart -> remove it (clears POST 0177).\n\n"
            "Keep the original dump: re-flashing it restores the machine\n"
            "to its previous state at any time.",
        )

    def decode_logon_request_ui(self):
        req_path, _ = QFileDialog.getOpenFileName(
            self,
            "Request file (LogonRequest.txt or ResetRequest.txt from the U1 USB key)",
            "",
            "Text (*.txt);;All Files (*)",
        )
        if not req_path:
            return
        key_path, _ = QFileDialog.getOpenFileName(
            self,
            "Private decode key (*_cert_private_key.pem from the unlock patch)",
            "",
            "PEM (*.pem);;All Files (*)",
        )
        if not key_path:
            return

        def task():
            with open(req_path, "rb") as f:
                req = f.read()
            with open(key_path, "rb") as f:
                key = f.read()
            return decode_logon_request(req, key)

        def done(code):
            grouped = " ".join(code[i : i + 4] for i in range(0, len(code), 4))
            self._log(f"Unlock code decoded: {grouped}")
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
        if not self.dxe_consent.isChecked():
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
        QMessageBox.information(
            self,
            "Autopatch Complete",
            "Patched image written to:\n" + report["output_path"] + "\n\n[ HOW TO USE THE PATCH ]\n"
            "1. Flash the PATCHED image\n"
            "2. Boot and enter BIOS settings (ENTER/F1)\n"
            "3. Enter any character when asked for Supervisor Password\n"
            "4. Press Enter when it shows Hardware ID\n"
            "5. Press Space twice when asked\n"
            "6. Power off\n"
            "7. Flash the ORIGINAL image back\n"
            "8. Reset BIOS settings to factory default\n\n"
            "You may need to hold the anti-tamper switch (tape) while booting,\n"
            "and remove the disk if it is locked.",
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

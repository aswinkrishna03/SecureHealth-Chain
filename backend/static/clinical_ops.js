/* SecureHealth Chain - Phase 4 Clinic Care UI (Appointments, e-Prescriptions, Lab Orders) */
(function () {
    "use strict";

    let clinicState = {
        subtab: "appointments",
        options: null,
        doctors: [],
        patients: [],
    };

    function esc(value) {
        return String(value == null ? "" : value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function byId(id) {
        return document.getElementById(id);
    }

    function showBanner(message, kind) {
        const el = byId("clinic-banner");
        if (!el) return;
        const styles = {
            ok: "bg-emerald-900/30 border-emerald-700 text-emerald-200",
            warn: "bg-amber-900/30 border-amber-700 text-amber-200",
            err: "bg-red-900/30 border-red-700 text-red-200",
        };
        el.className = "rounded-lg border px-4 py-2.5 text-sm " + (styles[kind] || styles.ok);
        el.textContent = message;
        el.classList.remove("hidden");
    }

    function clearBanner() {
        const el = byId("clinic-banner");
        if (el) el.classList.add("hidden");
    }

    async function apiJson(url, opts) {
        const res = await apiFetch(url, opts || {});
        let data = {};
        try {
            data = await res.json();
        } catch (_) {
            data = {};
        }
        if (!res.ok || data.success === false) {
            const err = new Error(data.message || `Request failed (${res.status})`);
            err.status = res.status;
            throw err;
        }
        return data;
    }

    function isDoctor() {
        return document.body.dataset.role === "doctor";
    }

    function canDispenseRx() {
        const r = document.body.dataset.role;
        return r === "doctor" || r === "pharmacist";
    }

    function canProcessLabs() {
        const r = document.body.dataset.role;
        return r === "doctor" || r === "lab_tech";
    }

    function fillSelect(id, items, getVal, getLabel) {
        const el = byId(id);
        if (!el) return;
        el.innerHTML = items.map(it => `<option value="${esc(getVal(it))}">${esc(getLabel(it))}</option>`).join("");
    }

    function visibleTabs(role) {
        if (role === "pharmacist") return ["prescriptions"];
        if (role === "lab_tech") return ["labs"];
        return ["doctor", "patient"].includes(role) ? ["appointments", "prescriptions", "labs"] : [];
    }

    function switchSubtab(name) {
        const allowed = visibleTabs(document.body.dataset.role);
        if (!allowed.includes(name)) name = allowed[0];
        clinicState.subtab = name;
        ["appointments", "prescriptions", "labs"].forEach(tab => {
            const panel = byId(`clinic-panel-${tab}`);
            if (panel) panel.classList.toggle("hidden", tab !== name);
        });
        document.querySelectorAll("[data-clinic-tab]").forEach(btn => {
            btn.hidden = !allowed.includes(btn.getAttribute("data-clinic-tab"));
            const active = btn.getAttribute("data-clinic-tab") === name;
            btn.className = active
                ? "px-4 py-2 rounded-lg text-sm font-medium bg-blue-600 text-white transition"
                : "px-4 py-2 rounded-lg text-sm font-medium bg-slate-800 text-slate-300 hover:bg-slate-700 transition";
        });
    }

    function badge(text, cls) {
        return `<span class="inline-block px-2 py-0.5 rounded text-xs font-medium border ${cls}">${esc(text)}</span>`;
    }

    function statusClass(status) {
        if (["COMPLETED", "DISPENSED"].includes(status)) return "bg-emerald-900/40 border-emerald-700 text-emerald-300";
        if (["CANCELLED", "NO_SHOW", "CRITICAL"].includes(status)) return "bg-red-900/40 border-red-700 text-red-300";
        if (["CONFIRMED", "CHECKED_IN", "SAMPLE_COLLECTED", "IN_PROGRESS", "ACTIVE", "HIGH", "LOW"].includes(status)) {
            return "bg-amber-900/40 border-amber-700 text-amber-300";
        }
        return "bg-slate-800 border-slate-700 text-slate-300";
    }

    function fmtTime(iso) {
        if (!iso) return "";
        const d = new Date(iso);
        return isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
    }

    function renderAppointments(rows) {
        const tbody = byId("clinic-apt-tbody");
        if (!tbody) return;
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="py-4 text-center text-slate-500">No appointments recorded yet.</td></tr>';
            return;
        }
        const doc = isDoctor();
        tbody.innerHTML = rows.map(a => {
            const btns = [];
            if (doc && a.status === "SCHEDULED") {
                btns.push(`<button type="button" data-apt-act="CONFIRMED" data-id="${esc(a.appointment_uuid)}" class="text-xs px-2 py-1 rounded bg-blue-600 text-white mr-1">Confirm</button>`);
            }
            if (doc && ["SCHEDULED", "CONFIRMED"].includes(a.status)) {
                btns.push(`<button type="button" data-apt-act="CHECKED_IN" data-id="${esc(a.appointment_uuid)}" class="text-xs px-2 py-1 rounded bg-amber-600 text-white mr-1">Check in</button>`);
            }
            if (doc && ["CONFIRMED", "CHECKED_IN"].includes(a.status)) {
                btns.push(`<button type="button" data-apt-act="COMPLETED" data-id="${esc(a.appointment_uuid)}" class="text-xs px-2 py-1 rounded bg-emerald-600 text-white mr-1">Complete</button>`);
            }
            if (["SCHEDULED", "CONFIRMED"].includes(a.status)) {
                btns.push(`<button type="button" data-apt-act="CANCELLED" data-id="${esc(a.appointment_uuid)}" class="text-xs px-2 py-1 rounded bg-red-600 text-white">Cancel</button>`);
            }
            return `<tr>
                <td class="py-2 pr-3 whitespace-nowrap">${esc(fmtTime(a.scheduled_at))}</td>
                <td class="py-2 pr-3">${esc(a.patient_name)}</td>
                <td class="py-2 pr-3">${esc(a.doctor_name)}</td>
                <td class="py-2 pr-3">${esc(a.visit_type)}</td>
                <td class="py-2 pr-3">${badge(a.status, statusClass(a.status))}</td>
                <td class="py-2 whitespace-nowrap">${btns.join("") || '<span class="text-xs text-slate-500">—</span>'}</td>
            </tr>`;
        }).join("");
    }

    function renderPrescriptions(rows) {
        const tbody = byId("clinic-rx-tbody");
        if (!tbody) return;
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="py-4 text-center text-slate-500">No prescriptions recorded yet.</td></tr>';
            return;
        }
        const doc = canDispenseRx();
        tbody.innerHTML = rows.map(r => {
            const btns = [];
            if (doc && r.hash_valid && r.status === "ACTIVE") {
                btns.push(`<button type="button" data-rx-act="DISPENSED" data-id="${esc(r.rx_uuid)}" class="text-xs px-2 py-1 rounded bg-emerald-600 text-white mr-1">Dispense</button>`);
                btns.push(`<button type="button" data-rx-act="CANCELLED" data-id="${esc(r.rx_uuid)}" class="text-xs px-2 py-1 rounded bg-red-600 text-white">Cancel</button>`);
            }
            if (doc && r.hash_valid && r.status === "DISPENSED") {
                btns.push(`<button type="button" data-rx-act="COMPLETED" data-id="${esc(r.rx_uuid)}" class="text-xs px-2 py-1 rounded bg-blue-600 text-white mr-1">Complete</button>`);
            }
            btns.push(`<button type="button" data-abdm-rx="${esc(r.rx_uuid)}" class="text-xs px-2 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-100">Export ABDM</button>`);
            const integrity = r.hash_valid
                ? badge("Hash OK", "bg-emerald-900/40 border-emerald-700 text-emerald-300")
                : badge("TAMPERED", "bg-red-900/40 border-red-700 text-red-300");
            const warn = r.allergy_warning ? `<div class="text-xs text-amber-300 mt-1">${esc(r.allergy_warning)}</div>` : "";
            return `<tr>
                <td class="py-2 pr-3"><div class="font-medium text-white">${esc(r.medication_name)} ${esc(r.dosage)}</div><div class="text-xs text-slate-400">${esc(r.route)} · ${esc(r.duration_days)}d · qty ${esc(r.quantity)}</div>${warn}</td>
                <td class="py-2 pr-3"><div>${esc(r.patient_name)}</div><div class="text-xs text-slate-400">${esc(r.doctor_name)}</div></td>
                <td class="py-2 pr-3">${esc(r.frequency)}</td>
                <td class="py-2 pr-3">${integrity}</td>
                <td class="py-2 pr-3">${badge(r.status, statusClass(r.status))}</td>
                <td class="py-2 whitespace-nowrap">${btns.join("") || '<span class="text-xs text-slate-500">Read-only</span>'}</td>
            </tr>`;
        }).join("");
    }

    function renderLabs(rows) {
        const tbody = byId("clinic-lab-tbody");
        if (!tbody) return;
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="py-4 text-center text-slate-500">No laboratory orders yet.</td></tr>';
            return;
        }
        const doc = canProcessLabs();
        tbody.innerHTML = rows.map(l => {
            const btns = [];
            if (doc && l.status === "ORDERED") {
                btns.push(`<button type="button" data-lab-act="SAMPLE_COLLECTED" data-id="${esc(l.order_uuid)}" class="text-xs px-2 py-1 rounded bg-blue-600 text-white mr-1">Sample collected</button>`);
            }
            if (doc && ["ORDERED", "SAMPLE_COLLECTED"].includes(l.status)) {
                btns.push(`<button type="button" data-lab-act="IN_PROGRESS" data-id="${esc(l.order_uuid)}" class="text-xs px-2 py-1 rounded bg-amber-600 text-white mr-1">Start lab</button>`);
            }
            if (doc && ["ORDERED", "SAMPLE_COLLECTED", "IN_PROGRESS"].includes(l.status)) {
                btns.push(`<button type="button" data-lab-result="${esc(l.order_uuid)}" data-lab-name="${esc(l.test_name)}" class="text-xs px-2 py-1 rounded bg-emerald-600 text-white mr-1">Record result</button>`);
                btns.push(`<button type="button" data-lab-act="CANCELLED" data-id="${esc(l.order_uuid)}" class="text-xs px-2 py-1 rounded bg-red-600 text-white mr-1">Cancel</button>`);
            }
            btns.push(`<button type="button" data-abdm-lab="${esc(l.order_uuid)}" class="text-xs px-2 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-100">Export ABDM</button>`);
            const resText = l.result_value
                ? `${esc(l.result_value)} ${esc(l.result_unit)} ${l.abnormal_flag ? badge(l.abnormal_flag, statusClass(l.abnormal_flag)) : ""}`
                : '<span class="text-xs text-slate-500">Pending</span>';
            return `<tr>
                <td class="py-2 pr-3"><div class="font-medium text-white">${esc(l.test_name)}</div><div class="text-xs text-slate-400">${esc(l.category)}${l.test_code ? " · " + esc(l.test_code) : ""}</div></td>
                <td class="py-2 pr-3">${esc(l.patient_name)}</td>
                <td class="py-2 pr-3">${badge(l.priority, l.priority === "STAT" ? statusClass("CRITICAL") : statusClass(l.priority))}</td>
                <td class="py-2 pr-3">${badge(l.status, statusClass(l.status))}</td>
                <td class="py-2 pr-3">${resText}</td>
                <td class="py-2 whitespace-nowrap">${btns.join("") || '<span class="text-xs text-slate-500">—</span>'}</td>
            </tr>`;
        }).join("");
    }

    let refreshSequence = 0;
    async function refreshClinicWorkspace() {
        const sequence = ++refreshSequence;
        const role = document.body.dataset.role || "";
        const doc = isDoctor();
        const aptPat = byId("apt-patient-wrap");
        const aptDoc = byId("apt-doctor-wrap");
        if (aptPat) aptPat.classList.toggle("hidden", !doc);
        if (aptDoc) aptDoc.classList.toggle("hidden", doc);
        const rxForm = byId("form-rx-create");
        const labForm = byId("form-lab-create");
        if (rxForm) rxForm.classList.toggle("hidden", !doc);
        if (labForm) labForm.classList.toggle("hidden", !doc);
        const allowed = visibleTabs(role);
        switchSubtab(clinicState.subtab);
        for (const [stat, tab] of [["apt", "appointments"], ["rx", "prescriptions"], ["lab", "labs"]]) {
            const tile = byId("clinic-stat-" + stat);
            if (tile) {
                tile.parentElement.hidden = !allowed.includes(tab);
                tile.textContent = "—";
            }
            byId("clinic-" + stat + "-tbody")?.replaceChildren();
        }
        if (!allowed.length) return;

        try {
            const emptyOk = Promise.resolve({ appointments: [], prescriptions: [], labs: [] });
            const [sumData, aptData, rxData, labData] = await Promise.all([
                apiJson("/api/clinical/summary"),
                (role === "doctor" || role === "patient") ? apiJson("/api/appointments") : emptyOk,
                (role === "doctor" || role === "patient" || role === "pharmacist") ? apiJson("/api/prescriptions") : emptyOk,
                (role === "doctor" || role === "patient" || role === "lab_tech") ? apiJson("/api/labs") : emptyOk,
            ]);
            if (sequence !== refreshSequence || role !== document.body.dataset.role) return;
            const s = sumData.summary || {};
            if (byId("clinic-stat-apt")) byId("clinic-stat-apt").textContent = String(s.appointments_upcoming || 0);
            if (byId("clinic-stat-rx")) byId("clinic-stat-rx").textContent = String(s.prescriptions_active || 0);
            if (byId("clinic-stat-lab")) byId("clinic-stat-lab").textContent = `${s.labs_pending || 0} / ${s.labs_critical || 0}`;

            clinicState.options = sumData.options || {};
            clinicState.doctors = sumData.doctors || [];
            clinicState.patients = sumData.patients || [];

            fillSelect("apt-visit-type", clinicState.options.visit_types || ["Consultation"], v => v, v => v);
            fillSelect("rx-route", clinicState.options.rx_routes || ["Oral"], v => v, v => v);
            fillSelect("lab-category", clinicState.options.lab_categories || ["Blood Panel"], v => v, v => v);
            fillSelect("lab-priority", clinicState.options.lab_priorities || ["ROUTINE"], v => v, v => v);
            fillSelect("lab-result-flag", clinicState.options.lab_abnormal_flags || ["NORMAL"], v => v, v => v);

            fillSelect("apt-doctor-id", clinicState.doctors, d => d.id, d => `${d.name} (${d.specialty})`);
            ["apt-patient-id", "rx-patient-id", "lab-patient-id"].forEach(id => {
                const field = byId(id);
                const previous = field?.value;
                fillSelect(id, clinicState.patients, p => p.id, p => `${p.name} (#${p.id})`);
                if (field) {
                    field.add(new Option("Choose a patient", ""), 0);
                    field.value = clinicState.patients.some(p => String(p.id) === previous) ? previous : "";
                }
            });

            renderAppointments(aptData.appointments || []);
            renderPrescriptions(rxData.prescriptions || []);
            renderLabs(labData.labs || []);
        } catch (err) {
            if (sequence !== refreshSequence) return;
            ["apt-patient-id", "rx-patient-id", "lab-patient-id", "apt-doctor-id"].forEach(id => byId(id)?.replaceChildren());
            showBanner(err.message, "err");
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll("[data-clinic-tab]").forEach(btn => {
            btn.addEventListener("click", () => switchSubtab(btn.getAttribute("data-clinic-tab")));
        });
        byId("clinic-refresh-btn")?.addEventListener("click", () => {
            clearBanner();
            refreshClinicWorkspace();
        });
        byId("lab-result-cancel")?.addEventListener("click", () => {
            byId("form-lab-result")?.classList.add("hidden");
        });

        byId("form-apt-create")?.addEventListener("submit", async (e) => {
            e.preventDefault();
            clearBanner();
            const doc = isDoctor();
            const rawDt = byId("apt-scheduled-at")?.value || "";
            const iso = rawDt ? new Date(rawDt).toISOString() : "";
            const payload = {
                scheduled_at: iso,
                visit_type: byId("apt-visit-type")?.value || "Consultation",
                duration_minutes: Number(byId("apt-duration")?.value || 30),
                reason: byId("apt-reason")?.value || "",
            };
            if (doc) payload.patient_id = Number(byId("apt-patient-id")?.value);
            else payload.doctor_id = Number(byId("apt-doctor-id")?.value);
            try {
                await apiJson("/api/appointments/create", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload),
                });
                showBanner("Appointment scheduled.", "ok");
                byId("apt-reason").value = "";
                refreshClinicWorkspace();
            } catch (err) {
                showBanner(err.message, err.status === 409 ? "warn" : "err");
            }
        });

        // Never carry a prior patient's warning acknowledgment to another prescription.
        for (const id of ["rx-patient-id", "rx-medication", "rx-dosage", "rx-frequency"]) {
            byId(id)?.addEventListener("input", () => {
                byId("rx-allergy-override").checked = false;
                byId("rx-override-reason").value = "";
            });
        }
        byId("form-rx-create")?.addEventListener("submit", async (e) => {
            e.preventDefault();
            clearBanner();
            try {
                const res = await apiJson("/api/prescriptions/create", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        patient_id: Number(byId("rx-patient-id")?.value),
                        medication_name: byId("rx-medication")?.value || "",
                        dosage: byId("rx-dosage")?.value || "",
                        frequency: byId("rx-frequency")?.value || "",
                        route: byId("rx-route")?.value || "Oral",
                        duration_days: Number(byId("rx-duration")?.value || 30),
                        quantity: Number(byId("rx-quantity")?.value || 30),
                        refills_allowed: Number(byId("rx-refills")?.value || 0),
                        instructions: byId("rx-instructions")?.value || "",
                        allergy_override: Boolean(byId("rx-allergy-override")?.checked),
                        allergy_override_reason: byId("rx-override-reason")?.value || "",
                    }),
                });
                const provider = res.prescription?.safety_source;
                const source = provider === "external_api" ? "External service responded."
                    : provider === "local_helper_fallback" ? "External service unavailable. Local checks only."
                    : "Local checks only.";
                const message = res.allergy_warning ? "Saved with override. " + res.allergy_warning : "Prescription saved.";
                showBanner(message + " " + source, res.allergy_warning || provider === "local_helper_fallback" ? "warn" : "ok");
                e.target.reset();
                refreshClinicWorkspace();
            } catch (err) {
                showBanner(err.message, err.status === 409 ? "warn" : "err");
            }
        });

        byId("form-lab-create")?.addEventListener("submit", async (e) => {
            e.preventDefault();
            clearBanner();
            try {
                await apiJson("/api/labs/create", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        patient_id: Number(byId("lab-patient-id")?.value),
                        test_name: byId("lab-test-name")?.value || "",
                        test_code: byId("lab-test-code")?.value || "",
                        category: byId("lab-category")?.value || "Blood Panel",
                        priority: byId("lab-priority")?.value || "ROUTINE",
                        clinical_indication: byId("lab-indication")?.value || "",
                    }),
                });
                showBanner("Laboratory order created.", "ok");
                e.target.reset();
                refreshClinicWorkspace();
            } catch (err) {
                showBanner(err.message, "err");
            }
        });

        byId("form-lab-result")?.addEventListener("submit", async (e) => {
            e.preventDefault();
            clearBanner();
            try {
                const res = await apiJson("/api/labs/result", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        order_uuid: byId("lab-result-uuid")?.value || "",
                        result_value: byId("lab-result-value")?.value || "",
                        result_unit: byId("lab-result-unit")?.value || "",
                        reference_range: byId("lab-result-range")?.value || "",
                        abnormal_flag: byId("lab-result-flag")?.value || "NORMAL",
                        result_notes: byId("lab-result-notes")?.value || "",
                    }),
                });
                byId("form-lab-result")?.classList.add("hidden");
                showBanner(res.critical_alert ? "CRITICAL lab result recorded and audited — notify treating clinician immediately." : "Laboratory result saved.", res.critical_alert ? "warn" : "ok");
                e.target.reset();
                refreshClinicWorkspace();
            } catch (err) {
                showBanner(err.message, "err");
            }
        });

        byId("tab-clinic")?.addEventListener("click", async (e) => {
            const btn = e.target.closest("button");
            if (!btn) return;
            try {
                if (btn.dataset.aptAct) {
                    await apiJson("/api/appointments/status", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ appointment_uuid: btn.dataset.id, status: btn.dataset.aptAct }),
                    });
                    showBanner(`Appointment updated to ${btn.dataset.aptAct}.`, "ok");
                    refreshClinicWorkspace();
                } else if (btn.dataset.rxAct) {
                    await apiJson("/api/prescriptions/status", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ rx_uuid: btn.dataset.id, status: btn.dataset.rxAct }),
                    });
                    showBanner(`Prescription updated to ${btn.dataset.rxAct}.`, "ok");
                    refreshClinicWorkspace();
                } else if (btn.dataset.labAct) {
                    await apiJson("/api/labs/status", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ order_uuid: btn.dataset.id, status: btn.dataset.labAct }),
                    });
                    showBanner(`Lab order updated to ${btn.dataset.labAct}.`, "ok");
                    refreshClinicWorkspace();
                } else if (btn.dataset.labResult) {
                    byId("lab-result-uuid").value = btn.dataset.labResult;
                    byId("lab-result-label").textContent = btn.dataset.labName || btn.dataset.labResult;
                    byId("form-lab-result").classList.remove("hidden");
                } else if (btn.dataset.abdmRx || btn.dataset.abdmLab) {
                    const isRx = Boolean(btn.dataset.abdmRx);
                    const id = isRx ? btn.dataset.abdmRx : btn.dataset.abdmLab;
                    const url = isRx
                        ? `/api/abdm/export/prescription?rx_uuid=${encodeURIComponent(id)}`
                        : `/api/abdm/export/lab?order_uuid=${encodeURIComponent(id)}`;
                    const data = await apiJson(url);
                    const blob = new Blob([JSON.stringify(data.bundle, null, 2)], { type: "application/fhir+json" });
                    const link = document.createElement("a");
                    link.href = URL.createObjectURL(blob);
                    link.download = `abdm-${isRx ? "rx" : "lab"}-${id}.json`;
                    document.body.appendChild(link);
                    link.click();
                    link.remove();
                    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
                    const valid = data.care_context?.validation?.valid;
                    showBanner(
                        valid
                            ? `Exported ABDM NRCeS R4 bundle (${id}) — local structural validation passed (external NHA not verified).`
                            : `Exported ABDM bundle (${id}) with validation warnings.`,
                        valid ? "ok" : "warn"
                    );
                }
            } catch (err) {
                showBanner(err.message, err.status === 409 ? "warn" : "err");
            }
        });
    });

    window.refreshClinicWorkspace = refreshClinicWorkspace;
})();

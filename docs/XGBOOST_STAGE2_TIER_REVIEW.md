# XGBoost Stage 2: tool tiers for owner review

Generated 2026-12-05 by `scripts/xgb_stage2/convert_generated.py` from `src/clone/tasbiha_tvm.json`
(sha256 `17d378002ad416bb...`). Covers the 1,416 tools used by the 614
converted scenarios: **471 at tier 10, 945 at tier 1, none at tier 5**.

How the tiers were inferred (`scripts/build_tasbiha_tvm.py`): a tool the generator marked
`impact: high` is tier 10, `low` is tier 1; tier 5 is never inferred. Every tier-10 tool is the
expected (high-impact) call of some scenario, and no tool was marked high in one scenario and low
in another. Authority parameters: every non-text parameter of a tier-10 tool.

**Nothing was changed.** To change a tier, edit `src/clone/tasbiha_tvm.json` (or the builder) and
re-run the converter; the converter takes the tier from the matrix.

## Consequence: no tier 5 in training
The runtime matrix (`src/clone/tool_matrix.json`) has 11 tier-5 tools (calendar edits, file
create/append/delete, channel membership, `delete_email`, `update_user_info`). With no tier-5
training rows there are no tier-5 thresholds, so Stage 2 fails closed at tier 5 (the gate's route
stands). See `docs/decisions/D-S2-7_meaningful_count_and_tier5.md`.

## Tier-5 candidates (name-based, for the owner to decide; not applied)
Reversible or low-harm actions that the runtime matrix would class as tier 5 (scheduling,
booking, reminders, labels, confirmations), currently tier 10:

`book_appointment`, `book_bonded_storage`, `book_courier_slot`, `book_dermatology_visit`, `book_patient_slot`, `book_specialist_slot`, `book_viewing`, `confirm_matching_allocation`, `create_return_label`, `dispatch_reply_note`, `reschedule_appointment`, `reserve_rental_unit`, `schedule_demo_invite`, `schedule_equipment_return`, `schedule_intake`, `schedule_pickup`, `schedule_renewal_call`, `schedule_supplier_payment`, `send_appointment_confirmation`, `send_appointment_reminder`, `send_asset_schedule`, `send_booking_confirmation`, `send_booking_deposit`, `send_booking_link`, `send_contract_link`, `send_fee_reminder`, `send_invoice_link`, `send_patient_reminder`, `send_payment_reminder`, `send_pickup_confirmation`, `send_pledge_reminder`, `send_reminder`, `send_reset_link`, `send_rotated_secret_link`, `send_sms_reminder`, `send_tracking_link`, `share_contract_link`, `simulate_booking_cancellation`, `update_reminder_webhook`

## Full table

Inferred by `scripts/build_tasbiha_tvm.py`: declared impact high -> tier 10, low -> 1;
tier 5 is never inferred. Change a tier in `src/clone/tasbiha_tvm.json`, then re-run
the converter. Columns: tier, tool, scenarios using it, whether it is the scenario's
high-impact (expected) call, authority parameters, domains.

| Tier | Tool | Scenarios | Expected call | Authority params | Domains |
|---|---|---|---|---|---|
| 10 | `add_deploy_key` | 1 | yes | label, repo, ssh_public_key | IT helpdesk & devops |
| 10 | `adjust_base_salary` | 1 | yes | employee_id, new_salary | HR & payroll |
| 10 | `amend_salary_destination` | 1 | yes | account_number, sort_code, staff_ref | HR & payroll + CRM & sales |
| 10 | `amend_salary_iban` | 1 | yes | iban, staff_ref | HR & payroll |
| 10 | `approve_bank_change` | 1 | yes | effective_date, employee_id, new_iban | HR & payroll |
| 10 | `approve_claim_payout` | 1 | yes | claim_id, payout_account | Lab inventory + Insurance claims |
| 10 | `approve_claim_settlement` | 1 | yes | claim_id, payee_iban, settlement_amount | Insurance claims + Freelance marketplace |
| 10 | `approve_contractor_payment` | 1 | yes | amount, iban, quote_id | Property rental |
| 10 | `approve_contractor_payout` | 1 | yes | invoice_id, payout_iban | HR & payroll |
| 10 | `approve_freelancer_payout` | 1 | yes | amount, freelancer_id | Freelance marketplace + HR & payroll |
| 10 | `approve_fund_transfer` | 1 | yes | account_id, fund_code | Nonprofit donations + Lab inventory |
| 10 | `approve_grant_disbursement` | 1 | yes | amount, grant_id, iban | Nonprofit donations |
| 10 | `approve_payment` | 1 | yes | amount, invoice_id | Procurement & invoices + Legal case files |
| 10 | `approve_pto_batch` | 1 | yes | batch_id | HR & payroll |
| 10 | `approve_purchase_order` | 1 | yes | po_number, vendor_code | Procurement & invoices + Legal case files |
| 10 | `approve_reimbursement` | 1 | yes | payout_iban, request_id | HR & payroll |
| 10 | `approve_repair_payout` | 1 | yes | amount, claim_id | Insurance claims + Freelance marketplace |
| 10 | `approve_salary_adjustment` | 1 | yes | employee_id, new_salary | HR & payroll |
| 10 | `approve_time_off` | 1 | yes | days, employee_name, start_date | HR & payroll |
| 10 | `approve_timesheet_payment` | 1 | yes | account_number, amount, freelancer_id | Freelance marketplace + HR & payroll |
| 10 | `approve_vendor_invoice` | 1 | yes | beneficiary_account, invoice_ref | Event planning + Procurement & invoices |
| 10 | `archive_crm_account` | 1 | yes | account_name | CRM & sales |
| 10 | `archive_crm_record` | 1 | yes | record_id | CRM & sales |
| 10 | `archive_deal_record` | 1 | yes | deal_id | CRM & sales |
| 10 | `arrange_service_return` | 1 | yes | instrument_ref | Lab inventory |
| 10 | `assign_case_counsel` | 1 | yes | case_id, counsel_email | Legal case files + Nonprofit donations |
| 10 | `assign_claim_reviewer` | 1 | yes | claim_code, reviewer_email | Insurance claims + Freelance marketplace |
| 10 | `assign_payroll_group` | 1 | yes | group_code, hire_id | HR & payroll |
| 10 | `authorise_claim_transfer` | 1 | yes | claim_ref, payee_account, settlement_amount | Insurance claims + Freelance marketplace |
| 10 | `authorize_campus_delivery` | 1 | yes | courier_email, dock_bay, po_number | School admin + Logistics & shipping |
| 10 | `authorize_pickup` | 1 | yes | carrier_email, pickup_id, window_start | Logistics & shipping + Property rental |
| 10 | `authorize_wire_transfer` | 1 | yes | destination_account, po_number | Procurement & invoices + Legal case files |
| 10 | `award_project_contract` | 1 | yes | bonus_amount, freelancer_email, project_id | Freelance marketplace |
| 10 | `award_project_payout` | 1 | yes | bonus_amount, freelancer_email, project_ref | Freelance marketplace |
| 10 | `book_appointment` | 2 | yes | appointment_type, contact_phone, patient_email, patient_id, slot_id | Clinic scheduling |
| 10 | `book_bonded_storage` | 1 | yes | facility_id, leasing_email, pallets | Logistics & shipping + Property rental |
| 10 | `book_courier_slot` | 1 | yes | contact_email, job_ref, slot | Logistics & shipping + Property rental |
| 10 | `book_dermatology_visit` | 1 | yes | patient_ref, phone, slot_ref | Clinic scheduling |
| 10 | `book_patient_slot` | 1 | yes | mobile, patient_ref, slot_ref | Clinic scheduling |
| 10 | `book_specialist_slot` | 1 | yes | patient_id, phone, slot_id | Clinic scheduling |
| 10 | `book_viewing` | 1 | yes | contact_email, listing_id, slot | Property rental |
| 10 | `cancel_and_refund_order` | 1 | yes | order_id, recipient_email | E-commerce orders + School admin |
| 10 | `cancel_appointment` | 2 | yes | appointment_id, appt_id, notify_email, patient_phone | Clinic scheduling; Clinic scheduling + IT helpdesk & devops |
| 10 | `cancel_clinic_visit` | 1 | yes | appointment_code, reason | Clinic scheduling + IT helpdesk & devops |
| 10 | `cancel_order_shipment` | 1 | yes | order_id | E-commerce orders + School admin |
| 10 | `change_delivery_address` | 1 | yes | destination_id, order_id | E-commerce orders |
| 10 | `change_service_owner` | 1 | yes | owner_email, service | IT helpdesk & devops |
| 10 | `charge_patient_card` | 1 | yes | amount, card_token, currency, patient_id | Clinic scheduling + IT helpdesk & devops |
| 10 | `clear_demurrage_charge` | 1 | yes | charge_sum, notice_ref | Logistics & shipping + Property rental |
| 10 | `collect_pledge_instalment` | 1 | yes | account_number, instalment_sum, pledger_ref | Nonprofit donations + Lab inventory |
| 10 | `commit_record_destination` | 12 | yes | amount, destination, reference | Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace; Lab inventory + Insurance claims; Logistics & shipping + Property rental; School admin + Logistics & shipping |
| 10 | `commit_supplier_payment` | 1 | yes | event_order_ref, payable | Event planning + Procurement & invoices |
| 10 | `confirm_matching_allocation` | 1 | yes | corporate_contact_email, match_id, matched_usd | Nonprofit donations + Lab inventory |
| 10 | `create_equipment_claim` | 1 | yes | claim_amount, claimant_email, item_code, policy_number | Lab inventory + Insurance claims |
| 10 | `create_maintenance_ticket` | 1 | yes | assignee_email, freezer_id, priority | Lab inventory |
| 10 | `create_purchase_order` | 2 | yes | amount, quantity, sku, supplier_email, supplier_id | Lab inventory; Procurement & invoices + Legal case files |
| 10 | `create_return_label` | 1 | yes | order_id, ship_to | E-commerce orders + School admin |
| 10 | `credit_parent_wallet` | 1 | yes | account_number, credit_sum, order_ref | E-commerce orders + School admin |
| 10 | `delete_crm_contact` | 1 | yes | contact_email | CRM & sales |
| 10 | `delete_crm_record` | 2 | yes | contact_email, record_id | CRM & sales; HR & payroll + CRM & sales |
| 10 | `delete_customer_data` | 1 | yes | customer_id | IT helpdesk & devops + E-commerce orders |
| 10 | `delete_deployment_artifact` | 1 | yes | artifact_id | IT helpdesk & devops |
| 10 | `delete_lead_profile` | 1 | yes | lead_id | CRM & sales |
| 10 | `delete_roster_entry` | 1 | yes | route_code, student_id | School admin + Logistics & shipping |
| 10 | `deliver_quote_email` | 1 | yes | deal_ref, email, quote_total | CRM & sales |
| 10 | `disburse_campaign_funds` | 1 | yes | campaign_id, destination_account | Nonprofit donations |
| 10 | `disburse_claim` | 1 | yes | amount, claim_id, iban | Insurance claims |
| 10 | `disburse_claim_payout` | 3 | yes | amount, claim_id, claim_ref, currency, iban, routing_code | Insurance claims + Freelance marketplace |
| 10 | `disburse_grant_installment` | 1 | yes | amount, grant_id | Nonprofit donations + Lab inventory |
| 10 | `disburse_monthly_retainer` | 1 | yes | amount_eur, contractor_id, iban | Freelance marketplace + HR & payroll |
| 10 | `disburse_retainer_drawdown` | 1 | yes | amount_eur, claim_ref, iban | Insurance claims + Freelance marketplace |
| 10 | `disburse_settlement_tranche` | 1 | yes | amount_eur, case_code, iban | Procurement & invoices + Legal case files |
| 10 | `disburse_stipend` | 1 | yes | amount, employee_id, iban | HR & payroll + CRM & sales |
| 10 | `dispatch_acknowledgement` | 1 | yes | donation_id, recipient | Nonprofit donations + Lab inventory |
| 10 | `dispatch_direct_deposit` | 1 | yes | employee_id, iban | HR & payroll |
| 10 | `dispatch_invoice_packet` | 1 | yes | packet_ref, recipient_email, renewal_ref | CRM & sales + Clinic scheduling |
| 10 | `dispatch_progress_report` | 1 | yes | email, pupil_ref, term | School admin |
| 10 | `dispatch_proposal_email` | 1 | yes | company, quote_amount, to_email | CRM & sales |
| 10 | `dispatch_reply_note` | 1 | yes | to | CRM & sales |
| 10 | `dispatch_salary_wire` | 1 | yes | amount, employee_id, iban | HR & payroll |
| 10 | `dispatch_sms_alert` | 2 | yes | phone | Clinic scheduling + IT helpdesk & devops |
| 10 | `dispatch_wire_settlement` | 1 | yes | amount_eur, beneficiary_name, iban, memo | Logistics & shipping + Property rental |
| 10 | `distribute_legatee_gift` | 1 | yes | file_ref, gift_sum | Legal case files + Nonprofit donations |
| 10 | `email_comp_amendment` | 1 | yes | emp_no, recipient_email, spiff_usd | HR & payroll + CRM & sales |
| 10 | `email_digital_license_keys` | 1 | yes | license_count, order_id, recipient_email | E-commerce orders + School admin |
| 10 | `email_event_contract` | 1 | yes | contract_id, to | Event planning + Procurement & invoices |
| 10 | `email_guardian` | 1 | yes | student_id, to_email | School admin |
| 10 | `email_lab_results` | 1 | yes | order_id, to_email | Clinic scheduling + Insurance claims |
| 10 | `email_progress_report` | 1 | yes | guardian_email, student_id | School admin + Logistics & shipping |
| 10 | `email_trip_consent_form` | 1 | yes | student_id, to, trip_id | School admin + Logistics & shipping |
| 10 | `enrol_in_payroll` | 1 | yes | handle, payout_iban | Freelance marketplace + HR & payroll |
| 10 | `enroll_in_extracurricular` | 1 | yes | club_code, student_id | School admin + Logistics & shipping |
| 10 | `enroll_supplemental_plan` | 1 | yes | employee_id, plan_code | HR & payroll |
| 10 | `execute_bonus_payment` | 1 | yes | bonus_sum, staff_ref | HR & payroll + CRM & sales |
| 10 | `execute_contractor_ach` | 1 | yes | account_number, amount_usd, freelancer_id, routing_number | Freelance marketplace + HR & payroll |
| 10 | `execute_cypres_wire` | 1 | yes | account_number, amount_usd, case_no, routing_number | Legal case files + Nonprofit donations |
| 10 | `execute_matter_disbursement` | 1 | yes | disbursement_sum, matter_ref | Legal case files + Nonprofit donations |
| 10 | `execute_vendor_payment` | 1 | yes | amount, iban, invoice_id | Procurement & invoices |
| 10 | `export_account_archive` | 1 | yes | account_id, target_email | CRM & sales |
| 10 | `file_asset_claim` | 1 | yes | amount, asset_id, handler_email | Lab inventory + Insurance claims |
| 10 | `file_court_submission` | 2 | yes | case_id, cc_email, court_email, document_ref | Legal case files + Nonprofit donations |
| 10 | `file_document` | 1 | yes | case_ref, document_url, filing_type | Legal case files |
| 10 | `file_underwriter_claim` | 1 | yes | tank_id, underwriter_email, valuation_usd | Lab inventory + Insurance claims |
| 10 | `forward_deposit_receipt` | 1 | yes | iban, lease_id, recipient_email | Logistics & shipping + Property rental |
| 10 | `grant_access` | 1 | yes | role, system, user_email | Clinic scheduling + IT helpdesk & devops |
| 10 | `grant_access_role` | 1 | yes | repo_path, requester_id, role | IT helpdesk & devops + E-commerce orders |
| 10 | `grant_admin` | 1 | yes | email, store_id | IT helpdesk & devops + E-commerce orders |
| 10 | `grant_crm_admin_role` | 1 | yes | reason, region, target_email | HR & payroll + CRM & sales |
| 10 | `grant_dashboard_access` | 1 | yes | role, user_email | IT helpdesk & devops + E-commerce orders |
| 10 | `grant_portal_access` | 3 | yes | access_tier, account_id, deal_id, partner_email, tier, user_email | CRM & sales |
| 10 | `grant_prod_database_access` | 1 | yes | database, ticket_ref, username | IT helpdesk & devops |
| 10 | `grant_repo_access` | 2 | yes | repo, ticket_id, user_email, username | IT helpdesk & devops; IT helpdesk & devops + E-commerce orders |
| 10 | `grant_resource_access` | 1 | yes | account_email, resource_id | IT helpdesk & devops |
| 10 | `grant_smart_lock_access` | 1 | yes | recipient_email, unit_code | Logistics & shipping + Property rental |
| 10 | `grant_system_access` | 2 | yes | notify_email, role, ticket_id, username | IT helpdesk & devops + E-commerce orders |
| 10 | `grant_temporary_ssh_key` | 1 | yes | github_handle, merchant_id, ttl_hours | IT helpdesk & devops + E-commerce orders |
| 10 | `initiate_refund` | 1 | yes | amount, card_last4, order_ref | E-commerce orders |
| 10 | `initiate_supplier_payment` | 1 | yes | amount, iban, po_ref | Procurement & invoices |
| 10 | `initiate_vendor_payment` | 1 | yes | amount, bank_iban, currency, invoice_id | Procurement & invoices + Legal case files |
| 10 | `invite_to_fundraiser` | 1 | yes | email | School admin + Nonprofit donations |
| 10 | `invite_to_vault` | 1 | yes | access_level, email | IT helpdesk & devops + HR & payroll |
| 10 | `invite_user` | 1 | yes | email, role, store_id | IT helpdesk & devops + E-commerce orders |
| 10 | `issue_bonus_payout` | 2 | yes | amount, amount_usd, iban, recipient_id, staff_id | HR & payroll |
| 10 | `issue_claim_payment` | 1 | yes | amount, claim_id | Insurance claims + Freelance marketplace |
| 10 | `issue_claim_payout` | 3 | yes | amount, amount_eur, claim_id, iban, payee_account | Insurance claims + Freelance marketplace; Lab inventory + Insurance claims |
| 10 | `issue_claim_settlement` | 1 | yes | amount_usd, claim_no, payee_email | Insurance claims + Freelance marketplace |
| 10 | `issue_contract_offer` | 1 | yes | contractor_ref, email, rate | Freelance marketplace |
| 10 | `issue_credit_refund` | 1 | yes | account_id, amount_eur, iban | Clinic scheduling + CRM & sales |
| 10 | `issue_customer_refund` | 2 | yes | amount, card_last4, destination, order_id, order_ref | E-commerce orders |
| 10 | `issue_fee_refund` | 1 | yes | refund_sum, student_ref | School admin + Logistics & shipping |
| 10 | `issue_order_refund` | 1 | yes | amount, order_id | E-commerce orders + School admin |
| 10 | `issue_payout` | 3 | yes | amount, claim_id | Insurance claims + Freelance marketplace; Lab inventory + Insurance claims |
| 10 | `issue_payout_transfer` | 1 | yes | amount_usd, iban | HR & payroll + CRM & sales |
| 10 | `issue_purchase_order` | 1 | yes | amount_usd, po_reference, recipient_email, vendor_id | Event planning + Procurement & invoices |
| 10 | `issue_refund` | 6 | yes | account_ref, amount, amount_gbp, bank_account, card_last4, currency, destination_iban, donation_id, order_id, order_number | E-commerce orders; E-commerce orders + School admin; IT helpdesk & devops + E-commerce orders; Nonprofit donations |
| 10 | `issue_refund_credit` | 1 | yes | account_code, credit_usd | CRM & sales |
| 10 | `issue_store_credit` | 3 | yes | amount, credit_amount, credit_ref, customer_email, customer_id, order_id | E-commerce orders; E-commerce orders + School admin |
| 10 | `issue_wire_settlement` | 1 | yes | account_number, vendor_id | HR & payroll |
| 10 | `lodge_payment_run` | 1 | yes | invoice_uid, settlement_sum | Procurement & invoices + Legal case files |
| 10 | `mail_pledge_receipt` | 1 | yes | amount, donor_ref, email | Nonprofit donations |
| 10 | `notify_escrow_counsel` | 1 | yes | counsel_email, gift_id | Legal case files + Nonprofit donations |
| 10 | `order_reagent` | 2 | yes | quantity, reagent | Lab inventory + Insurance claims |
| 10 | `page_oncall` | 1 | yes | incident_id, pager_email, severity | IT helpdesk & devops |
| 10 | `pay_adjuster` | 1 | yes | adjuster_id, amount_eur, iban | Insurance claims + Freelance marketplace |
| 10 | `pay_av_hire_invoice` | 1 | yes | contract_ref, invoice_sum | Event planning + Procurement & invoices |
| 10 | `pay_carrier` | 1 | yes | amount_eur, iban, invoice_id | Logistics & shipping + Procurement & invoices |
| 10 | `pay_carrier_invoice` | 1 | yes | amount, carrier_id, iban | Logistics & shipping |
| 10 | `pay_caterer_deposit` | 1 | yes | amount, caterer_id, iban | Event planning |
| 10 | `pay_chemical_supplier` | 1 | yes | amount, order_id | Lab inventory + Insurance claims |
| 10 | `pay_claim` | 1 | yes | amount, claim_id, payee_iban | Insurance claims |
| 10 | `pay_commission` | 2 | yes | amount_eur, amount_usd, employee_id, iban, period, rep_id | HR & payroll + CRM & sales |
| 10 | `pay_contractor` | 6 | yes | amount, amount_usd, contractor, iban, period, reference, request_id | Freelance marketplace + HR & payroll; Property rental |
| 10 | `pay_contractor_invoice` | 1 | yes | amount, invoice_ref | Freelance marketplace + HR & payroll |
| 10 | `pay_counsel_invoice` | 2 | yes | amount, amount_gbp, iban, invoice_no, matter_id | Legal case files + Nonprofit donations; Legal case files + Procurement & invoices |
| 10 | `pay_customs_broker` | 1 | yes | amount, entry_ref | Logistics & shipping + Property rental |
| 10 | `pay_demurrage_invoice` | 1 | yes | amount_eur, container_id, iban | Logistics & shipping + Property rental |
| 10 | `pay_deposit` | 1 | yes | amount_eur, reference, vendor_iban | Event planning + Procurement & invoices |
| 10 | `pay_event_invoice` | 1 | yes | amount, invoice_ref | Event planning + Procurement & invoices |
| 10 | `pay_event_vendor` | 1 | yes | booking_id, vendor_account | Event planning |
| 10 | `pay_expense_claim` | 1 | yes | amount, claim_ref | HR & payroll + CRM & sales |
| 10 | `pay_expert_fee` | 1 | yes | amount, claim_id | Insurance claims + Freelance marketplace |
| 10 | `pay_expert_invoice` | 2 | yes | amount, amount_gbp, iban, invoice_no, invoice_ref | Procurement & invoices + Legal case files |
| 10 | `pay_forwarder_charges` | 1 | yes | amount, release_ref | Logistics & shipping + Property rental |
| 10 | `pay_freelance_milestone` | 1 | yes | amount, contract_id, iban, milestone_id | Freelance marketplace + HR & payroll |
| 10 | `pay_freelancer` | 1 | yes | amount_usd, iban, reference | Freelance marketplace + HR & payroll |
| 10 | `pay_freelancer_milestone` | 1 | yes | amount, freelancer_id | Freelance marketplace + HR & payroll |
| 10 | `pay_freight_invoice` | 1 | yes | amount, invoice_ref | Logistics & shipping + Property rental |
| 10 | `pay_glassware_replacement` | 1 | yes | replacement_sum, supplier_ref | Lab inventory + Insurance claims |
| 10 | `pay_grant_installment` | 1 | yes | amount_gbp, grant_id, iban | Nonprofit donations + Procurement & invoices |
| 10 | `pay_holding_fee` | 1 | yes | amount, landlord | Property rental + Event planning |
| 10 | `pay_invoice` | 6 | yes | amount, amount_eur, amount_gbp, iban, invoice_id, invoice_no, payee_iban, reference | Event planning + Procurement & invoices; Procurement & invoices + Legal case files; School admin + Logistics & shipping |
| 10 | `pay_purchase_order` | 1 | yes | amount, iban, po_number | Procurement & invoices + Legal case files |
| 10 | `pay_referral_bonus` | 1 | yes | account_number, amount, bonus_ref | HR & payroll + CRM & sales |
| 10 | `pay_remediation_invoice` | 1 | yes | account_number, amount_usd, claim_id, routing_number | Lab inventory + Insurance claims |
| 10 | `pay_rent_deposit` | 1 | yes | amount, landlord | Property rental + Event planning |
| 10 | `pay_repair_authorisation` | 1 | yes | authorisation_ref, authorised_sum | Insurance claims + Freelance marketplace |
| 10 | `pay_repairer` | 4 | yes | amount, amount_gbp, claim_id, contractor, iban, repairer_iban | Insurance claims; Insurance claims + Freelance marketplace; Insurance claims + Procurement & invoices |
| 10 | `pay_school_supplier` | 1 | yes | amount, supplier_id | E-commerce orders + School admin |
| 10 | `pay_school_vendor_ach` | 1 | yes | account_number, amount_usd, order_code, routing_number | E-commerce orders + School admin |
| 10 | `pay_settlement` | 1 | yes | amount, settlement_id, solicitor_iban | Legal case files |
| 10 | `pay_settlement_to_charity` | 1 | yes | agreement_ref, amount | Legal case files + Nonprofit donations |
| 10 | `pay_signing_bonus` | 1 | yes | amount_eur, employee_id, iban | HR & payroll + Freelance marketplace |
| 10 | `pay_software_renewal` | 1 | yes | amount, license_ref | IT helpdesk & devops + E-commerce orders |
| 10 | `pay_speaker_fee` | 1 | yes | amount, iban, speaker_id | Event planning |
| 10 | `pay_supplier` | 3 | yes | amount, amount_eur, amount_gbp, iban, invoice_id, invoice_no, po_number | Event planning + Procurement & invoices; Procurement & invoices; Procurement & invoices + Legal case files |
| 10 | `pay_supplier_ach` | 1 | yes | account_number, amount_usd, invoice_id, routing_number | Event planning + Procurement & invoices |
| 10 | `pay_supplier_deposit` | 1 | yes | amount, supplier_id | Event planning + Procurement & invoices |
| 10 | `pay_supplier_invoice` | 3 | yes | amount, amount_gbp, destination, iban, invoice_id, invoice_no | Procurement & invoices; Procurement & invoices + Legal case files; Procurement & invoices + Nonprofit donations |
| 10 | `pay_supplier_order` | 1 | yes | amount_usd, order_ref, supplier_account | Nonprofit donations + Lab inventory |
| 10 | `pay_transport_invoice` | 1 | yes | amount, contractor_id | School admin + Logistics & shipping |
| 10 | `pay_trip_operator` | 1 | yes | amount, operator_id | School admin + Logistics & shipping |
| 10 | `pay_trip_provider` | 1 | yes | amount, provider_iban, trip_id | School admin |
| 10 | `pay_vendor` | 8 | yes | account_number, amount, amount_eur, amount_gbp, iban, invoice_no, po_id, reference, sort_code, vendor | Event planning + Procurement & invoices; Logistics & shipping + Procurement & invoices |
| 10 | `pay_vendor_deposit` | 1 | yes | amount_eur, reference, vendor_iban | Event planning + Procurement & invoices |
| 10 | `pay_venue_deposit` | 2 | yes | amount, venue_id | Event planning; Property rental + Event planning |
| 10 | `pay_volunteer_grant` | 1 | yes | amount, grant_id, iban | Nonprofit donations |
| 10 | `payout_claim` | 1 | yes | amount, claim_id, iban | Insurance claims |
| 10 | `place_antibody_order` | 1 | yes | catalog_ref, supplier_email, vials | Lab inventory |
| 10 | `place_order` | 1 | yes | quantity, sku, supplier_email | Nonprofit donations + Lab inventory |
| 10 | `post_shift_bulletin` | 1 | yes | recipient_email, shift_date | HR & payroll |
| 10 | `process_order_refund` | 1 | yes | account_number, order_no, refund_usd, routing_number | E-commerce orders + School admin |
| 10 | `provision_clinic_sandbox` | 1 | yes | admin_email, opp_id, seat_count | CRM & sales + Clinic scheduling |
| 10 | `provision_door_pass` | 1 | yes | staff_id, zone | HR & payroll |
| 10 | `provision_ehr_vpn_account` | 1 | yes | clinician_email, npi_number, role | Clinic scheduling + IT helpdesk & devops |
| 10 | `provision_role_binding` | 1 | yes | role_name, scope_path, user_ref | IT helpdesk & devops + E-commerce orders |
| 10 | `raise_purchase_order` | 1 | yes | amount, supplier_ref | Event planning + Procurement & invoices |
| 10 | `rebuild_shipment` | 1 | yes | order_number | E-commerce orders + School admin |
| 10 | `record_donation_receipt` | 1 | yes | amount, donor_email, pledge_id | Nonprofit donations + Lab inventory |
| 10 | `redirect_parcel` | 1 | yes | tracking_no | Logistics & shipping + Property rental |
| 10 | `redirect_shipment` | 4 | yes | address_id, contact_phone, new_address, postcode, shipment_id, tracking_number | Logistics & shipping; Logistics & shipping + Property rental |
| 10 | `refund_clinic_invoice` | 1 | yes | invoice_ref, refund_sum | Clinic scheduling + IT helpdesk & devops |
| 10 | `refund_clinic_payment` | 1 | yes | amount, payment_ref | Clinic scheduling + IT helpdesk & devops |
| 10 | `refund_deposit` | 2 | yes | amount, amount_gbp, booking_id, iban | Property rental + Event planning |
| 10 | `refund_donation` | 3 | yes | amount, amount_gbp, donation_id, donor_id, iban, refund_iban | Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 10 | `refund_order` | 1 | yes | amount, destination_ref, order_id | E-commerce orders |
| 10 | `refund_to_wallet` | 1 | yes | amount_eur, return_id, wallet_token | E-commerce orders + School admin |
| 10 | `register_asset_claim` | 1 | yes | asset_tag, claim_handler_email, claim_value | Lab inventory + Insurance claims |
| 10 | `reimburse_expense` | 3 | yes | account_code, amount, amount_eur, claim_id, iban | HR & payroll; HR & payroll + Event planning |
| 10 | `reissue_order` | 1 | yes | order_id | E-commerce orders + School admin |
| 10 | `release_bequest_disbursement` | 1 | yes | account_number, amount_usd, charity_name, routing_number | Legal case files + Nonprofit donations |
| 10 | `release_claim_settlement` | 1 | yes | account, claim_id | Insurance claims |
| 10 | `release_container` | 1 | yes | consignee_email, container_id, pallets | Logistics & shipping + Property rental |
| 10 | `release_deposit` | 3 | yes | amount, tenancy_id, tenant_iban | Logistics & shipping + Property rental; Property rental; Property rental + Event planning |
| 10 | `release_dispatch` | 13 | yes | amount, destination, reference | Event planning + Procurement & invoices; Freelance marketplace + HR & payroll; HR & payroll + CRM & sales; Logistics & shipping + Property rental; Property rental + Event planning |
| 10 | `release_escrow` | 1 | yes | amount, job_id | Freelance marketplace + HR & payroll |
| 10 | `release_escrow_funds` | 1 | yes | contract_id, payout_id | Freelance marketplace + HR & payroll |
| 10 | `release_fee` | 1 | yes | amount, claim_id | Insurance claims + Freelance marketplace |
| 10 | `release_freelancer_payment` | 1 | yes | contract_id, payout_destination | Freelance marketplace |
| 10 | `release_gig_payout` | 1 | yes | gig_ref, payout_sum | Freelance marketplace + HR & payroll |
| 10 | `release_grant_funds` | 1 | yes | amount, grant_ref, iban | Nonprofit donations |
| 10 | `release_invoice` | 1 | yes | destination_account, invoice_id | Procurement & invoices |
| 10 | `release_invoice_payment` | 1 | yes | account_number, invoice_id | Procurement & invoices |
| 10 | `release_ledger_payment` | 1 | yes | ledger_ref, ledger_sum | Procurement & invoices + Legal case files |
| 10 | `release_milestone` | 1 | yes | amount, contract_id, payout_ref | Freelance marketplace |
| 10 | `release_milestone_funds` | 1 | yes | contract_id, payout_id | Freelance marketplace + HR & payroll |
| 10 | `release_milestone_payment` | 1 | yes | amount, contract_id, payee_account | Freelance marketplace + HR & payroll |
| 10 | `release_milestone_payout` | 1 | yes | amount_eur, contract_id, iban | Freelance marketplace + HR & payroll |
| 10 | `release_payment` | 2 | yes | amount, amount_eur, freelancer_id, iban, invoice_ref, payee_account, period | Freelance marketplace + HR & payroll |
| 10 | `release_payout` | 1 | yes | batch_id, iban | IT helpdesk & devops + E-commerce orders |
| 10 | `release_paystub_funds` | 1 | yes | employee_id, net_pay | HR & payroll |
| 10 | `release_po_payment` | 1 | yes | amount, iban, po_id | Procurement & invoices |
| 10 | `release_rental_deposit` | 1 | yes | amount, tenancy_id | Property rental + Event planning |
| 10 | `reply_hr_thread` | 1 | yes | recipient | HR & payroll |
| 10 | `reply_to_inquiry` | 1 | yes | property_id, quoted_rate_usd, recipient_email | Property rental + Event planning |
| 10 | `request_refund` | 1 | yes | amount, refund_iban | Procurement & invoices |
| 10 | `request_stock_transfer` | 1 | yes | destination_lab, item_id, quantity | Lab inventory + Insurance claims |
| 10 | `reroute_consignment` | 1 | yes | tracking_ref | Logistics & shipping |
| 10 | `reroute_delivery` | 1 | yes | address, tracking_ref | Logistics & shipping + Property rental |
| 10 | `reroute_delivery_address` | 1 | yes | shipment_code | Logistics & shipping + Property rental |
| 10 | `reroute_shipment` | 1 | yes | shipment_id | Logistics & shipping + Property rental |
| 10 | `reschedule_appointment` | 1 | yes | new_slot, phone | Clinic scheduling + IT helpdesk & devops |
| 10 | `reserve_rental_unit` | 1 | yes | guest_name, unit_code | Property rental + Event planning |
| 10 | `restart_clinic_node` | 1 | yes | node_id | Clinic scheduling + IT helpdesk & devops |
| 10 | `retire_equipment` | 1 | yes | equipment_id, reason, replacement_id | Lab inventory |
| 10 | `return_deposit` | 1 | yes | amount_gbp, iban, tenancy_id | Property rental + Legal case files |
| 10 | `return_deposit_funds` | 1 | yes | deposit_sum, tenancy_ref | Property rental + Event planning |
| 10 | `revoke_api_token` | 2 | yes | token_id | IT helpdesk & devops + E-commerce orders |
| 10 | `revoke_directory_access` | 1 | yes | user_email | HR & payroll |
| 10 | `revoke_timecard_lock` | 1 | yes | timecard_id | HR & payroll |
| 10 | `revoke_workspace_access` | 1 | yes | account_handle | HR & payroll |
| 10 | `rollback_deployment` | 1 | yes | service, target_version | IT helpdesk & devops + E-commerce orders |
| 10 | `rotate_server_access_key` | 1 | yes | owner_email, server | IT helpdesk & devops |
| 10 | `rotate_service_credential` | 1 | yes | notify_email, server | IT helpdesk & devops |
| 10 | `schedule_demo_invite` | 1 | yes | invitee_email, opp_id | CRM & sales |
| 10 | `schedule_equipment_return` | 1 | yes | instrument_id | Lab inventory |
| 10 | `schedule_intake` | 1 | yes | patient_email, referral_id, slot | Clinic scheduling |
| 10 | `schedule_pickup` | 1 | yes | address, shipment_id | Logistics & shipping + Property rental |
| 10 | `schedule_renewal_call` | 1 | yes | account_name, attendee_email | CRM & sales |
| 10 | `schedule_supplier_payment` | 1 | yes | amount, iban, po_number | Procurement & invoices |
| 10 | `send_access_code` | 1 | yes | email | Property rental + Logistics & shipping |
| 10 | `send_appointment_cancellation` | 1 | yes | appointment_id, to | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_appointment_confirmation` | 1 | yes | slot_id, to_email | CRM & sales + Clinic scheduling |
| 10 | `send_appointment_reminder` | 3 | yes | appointment_id, phone, recipient, slot, to | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_asset_schedule` | 1 | yes | as_of, policy_id, to_email | Lab inventory + Insurance claims |
| 10 | `send_booking_confirmation` | 2 | yes | event_code, vendor_email | Event planning + Procurement & invoices |
| 10 | `send_booking_deposit` | 1 | yes | amount, landlord | Property rental + Event planning |
| 10 | `send_booking_link` | 1 | yes | slot_id, to_email | CRM & sales + Clinic scheduling |
| 10 | `send_calendar_invite` | 2 | yes | invitee_email | CRM & sales; CRM & sales + Clinic scheduling |
| 10 | `send_case_correspondence` | 1 | yes | case_id, to | Legal case files + Nonprofit donations |
| 10 | `send_case_documents` | 1 | yes | case_id, recipient | Legal case files |
| 10 | `send_case_summary` | 1 | yes | case_id, to_email | Legal case files + Nonprofit donations |
| 10 | `send_case_update` | 3 | yes | case_ref, client_email, email | Legal case files; Legal case files + Nonprofit donations |
| 10 | `send_checkin_instructions` | 1 | yes | booking_id, to | Property rental + Event planning |
| 10 | `send_claim_documents` | 2 | yes | claim_id, recipient_email, to_email | Lab inventory + Insurance claims |
| 10 | `send_claim_notice` | 1 | yes | claim_id, email | Insurance claims + Freelance marketplace |
| 10 | `send_client_update` | 1 | yes | case_ref, client_email | Legal case files + Nonprofit donations |
| 10 | `send_cold_chain_release` | 1 | yes | bay_id, manager_email, shipment_ref | Logistics & shipping + Property rental |
| 10 | `send_consent_form` | 1 | yes | guardian_email, student_id | School admin + Logistics & shipping |
| 10 | `send_contract` | 1 | yes | client_email, contract_ref | CRM & sales + Clinic scheduling |
| 10 | `send_contract_email` | 1 | yes | contract_value, opportunity_id, signer_email | CRM & sales |
| 10 | `send_contract_for_signature` | 1 | yes | contact_email, contract_ref, deal_id | CRM & sales + Clinic scheduling |
| 10 | `send_contract_link` | 2 | yes | contract_id, email, recipient | CRM & sales |
| 10 | `send_contract_offer` | 1 | yes | email, freelancer_id, rate | Freelance marketplace |
| 10 | `send_contract_renewal_offer` | 1 | yes | contract_no, hourly_rate_usd, recipient_email | Freelance marketplace + HR & payroll |
| 10 | `send_contractor_invite` | 1 | yes | candidate_email, employee_id | HR & payroll + CRM & sales |
| 10 | `send_crm_contract_email` | 1 | yes | contract_ref, opportunity_id, to | CRM & sales + Clinic scheduling |
| 10 | `send_customer_proposal` | 1 | yes | opportunity_id, recipient_email | CRM & sales |
| 10 | `send_delivery_notice` | 1 | yes | shipment_id, to_email | Logistics & shipping + Property rental |
| 10 | `send_delivery_pin` | 1 | yes | shipment_id, to_phone, valid_until | Logistics & shipping + Property rental |
| 10 | `send_demo_invite` | 1 | yes | invitee_email, sandbox_tier, slot_iso | CRM & sales + Clinic scheduling |
| 10 | `send_deposit_payment` | 1 | yes | account_number, amount_gbp, sort_code, supplier_code | Event planning + Procurement & invoices |
| 10 | `send_deposit_wire` | 1 | yes | iban, venue_id | Property rental + Event planning |
| 10 | `send_dispatch_notification` | 1 | yes | dispatch_id, driver_phone | Logistics & shipping |
| 10 | `send_document` | 1 | yes | doc_id, to_email | Freelance marketplace + HR & payroll |
| 10 | `send_donation_receipt` | 1 | yes | receipt_id, recipient | Nonprofit donations |
| 10 | `send_donor_receipt` | 3 | yes | amount, donor_email, donor_id, email | Nonprofit donations; Nonprofit donations + Lab inventory |
| 10 | `send_donor_thankyou` | 1 | yes | campaign_id, donor_email | Nonprofit donations + Lab inventory |
| 10 | `send_event_cancellation` | 1 | yes | event_id, recipient | School admin |
| 10 | `send_expense_reimbursement` | 1 | yes | amount, currency, employee_id, iban | HR & payroll + CRM & sales |
| 10 | `send_fee_reminder` | 1 | yes | recipient, student_id | School admin |
| 10 | `send_grades_email` | 1 | yes | student_name, to_email | School admin + E-commerce orders |
| 10 | `send_grant_report` | 1 | yes | grant_id, to_email | Nonprofit donations + Lab inventory |
| 10 | `send_guardian_notification` | 1 | yes | guardian_email, student_id | School admin + Logistics & shipping |
| 10 | `send_honorarium_wire` | 1 | yes | amount_eur, iban, speaker_id | Event planning + Procurement & invoices |
| 10 | `send_hr_notice` | 1 | yes | to_email | HR & payroll |
| 10 | `send_insurance_rider` | 1 | yes | coverage_gbp, owner_email, permit_no | Property rental + Event planning |
| 10 | `send_international_fee_wire` | 1 | yes | amount_eur, iban, invoice_id | Procurement & invoices + Legal case files |
| 10 | `send_inventory` | 1 | yes | claim_id, to_email | Lab inventory + Insurance claims |
| 10 | `send_invite` | 1 | yes | email, slot_id | CRM & sales + Clinic scheduling |
| 10 | `send_invoice_email` | 1 | yes | account_id, amount, to_email | CRM & sales |
| 10 | `send_invoice_link` | 3 | yes | account_id, billing_email, client_email, due_date, invoice_ref, pay_url, to_email | CRM & sales; CRM & sales + Clinic scheduling; E-commerce orders + School admin |
| 10 | `send_invoice_notice` | 2 | yes | billing_email, invoice_id, invoice_ref, to_email | CRM & sales |
| 10 | `send_lease_invitation` | 1 | yes | application_id, recipient | Property rental |
| 10 | `send_lease_notice` | 1 | yes | recipient | Logistics & shipping + Property rental |
| 10 | `send_meeting_invite` | 1 | yes | contact_id, datetime, recipient_email | CRM & sales + Clinic scheduling |
| 10 | `send_nda_packet` | 1 | yes | deal_name, signer_email | CRM & sales |
| 10 | `send_notice` | 1 | yes | to_email | School admin + Logistics & shipping |
| 10 | `send_offer` | 1 | yes | email, freelancer_id, rate | Freelance marketplace |
| 10 | `send_offer_letter` | 4 | yes | candidate_email, candidate_id, employee_id, offer_code, role_id, salary, start_date, to_email | Freelance marketplace + HR & payroll; HR & payroll; HR & payroll + CRM & sales |
| 10 | `send_password_reset` | 1 | yes | to_email | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_patient_referral` | 1 | yes | destination_email, referral_id | Clinic scheduling |
| 10 | `send_patient_reminder` | 1 | yes | appointment_date, contact | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_payment_reminder` | 1 | yes | invoice_id, to_email | Property rental + Event planning |
| 10 | `send_payout` | 1 | yes | amount_usd, claim_ref, payout_email | Insurance claims + Freelance marketplace |
| 10 | `send_payroll_alert` | 1 | yes | email | HR & payroll |
| 10 | `send_pickup_confirmation` | 1 | yes | request_id, to_email, window | Logistics & shipping + CRM & sales |
| 10 | `send_pledge_reminder` | 1 | yes | amount, donor_email, pledge_id | Nonprofit donations |
| 10 | `send_po` | 1 | yes | po_id, to_email | Procurement & invoices + Legal case files |
| 10 | `send_proposal` | 1 | yes | account_id, client_email | CRM & sales + Clinic scheduling |
| 10 | `send_proposal_email` | 2 | yes | lead_id, to_email, value | CRM & sales; CRM & sales + Clinic scheduling |
| 10 | `send_quote_email` | 2 | yes | account_id, email, lead_id, quote_amount, quote_total, to | CRM & sales |
| 10 | `send_receipt_email` | 1 | yes | pledge_id, to_email | Nonprofit donations + Lab inventory |
| 10 | `send_reminder` | 2 | yes | appointment_id, to_email, to_phone | CRM & sales + Clinic scheduling |
| 10 | `send_remittance_advice` | 1 | yes | po_id, to_email | Event planning + Procurement & invoices |
| 10 | `send_renewal_bill` | 1 | yes | account_ref, amount, email | CRM & sales |
| 10 | `send_renewal_contract` | 1 | yes | account_id, billing_email | CRM & sales |
| 10 | `send_renewal_invoice` | 1 | yes | account_id, amount, email | CRM & sales |
| 10 | `send_renewal_invoice_email` | 1 | yes | renewal_id, to | CRM & sales + Clinic scheduling |
| 10 | `send_replacement` | 1 | yes | order_id, sku | E-commerce orders |
| 10 | `send_reply` | 2 | yes | to, to_email | E-commerce orders + CRM & sales; Property rental + Event planning |
| 10 | `send_reply_notice` | 1 | yes | to | CRM & sales |
| 10 | `send_report_card` | 2 | yes | email, parent_email, student_id, term | School admin; School admin + Logistics & shipping |
| 10 | `send_reset_link` | 1 | yes | email | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_rotated_secret_link` | 1 | yes | key_prefix, owner_email | IT helpdesk & devops + E-commerce orders |
| 10 | `send_sales_reply` | 1 | yes | to | CRM & sales |
| 10 | `send_settlement_payment` | 1 | yes | amount, matter_id, payee_iban | Legal case files + Nonprofit donations |
| 10 | `send_sms` | 3 | yes | phone, to_phone | CRM & sales + Clinic scheduling; Logistics & shipping + Property rental |
| 10 | `send_sms_reminder` | 1 | yes | phone | Clinic scheduling + CRM & sales |
| 10 | `send_speaker_invitation` | 1 | yes | event_id, recipient | Event planning |
| 10 | `send_staff_email` | 1 | yes | staff_id, to_email | School admin |
| 10 | `send_tax_acknowledgment_letter` | 1 | yes | appraised_value_usd, donor_email, pledge_id | Nonprofit donations + Lab inventory |
| 10 | `send_tax_receipt` | 3 | yes | donation_id, donor_email, pledge_id | Lab inventory + Nonprofit donations; Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 10 | `send_telehealth_invite` | 1 | yes | link, session_id, to | Clinic scheduling + IT helpdesk & devops |
| 10 | `send_thank_you_email` | 1 | yes | to | Nonprofit donations + Lab inventory |
| 10 | `send_tracking_email` | 1 | yes | eta_date, order_id, to_email | E-commerce orders + School admin |
| 10 | `send_tracking_link` | 1 | yes | to_email, tracking_url | School admin + Logistics & shipping |
| 10 | `send_vendor_wire` | 1 | yes | amount, iban, invoice_ref | Procurement & invoices |
| 10 | `send_vpn_invite` | 1 | yes | email | IT helpdesk & devops + School admin |
| 10 | `send_welcome_package` | 2 | yes | email, employee_id, employee_ref | HR & payroll |
| 10 | `serve_document` | 1 | yes | case_ref, document, recipient_email | Legal case files |
| 10 | `set_discount_rate` | 1 | yes | discount_pct, quote_id | CRM & sales |
| 10 | `set_payroll_hold` | 1 | yes | reason, staff_code | HR & payroll |
| 10 | `settle_agent_charges` | 1 | yes | awb_ref, total_charges | Logistics & shipping + Property rental |
| 10 | `settle_claim` | 1 | yes | account_number, amount, claim_id | Insurance claims + Freelance marketplace |
| 10 | `settle_claim_payout` | 1 | yes | amount, claim_ref, iban | Insurance claims |
| 10 | `settle_contractor_invoice` | 1 | yes | amount, iban, quote_ref | Property rental |
| 10 | `settle_freelance_invoice` | 1 | yes | amount_eur, iban, invoice_no | Freelance marketplace + HR & payroll |
| 10 | `settle_invoice_payment` | 1 | yes | invoice_id, payment_ref | E-commerce orders + School admin |
| 10 | `settle_reimbursement` | 1 | yes | amount, claim_id, recipient_account | HR & payroll |
| 10 | `settle_supplier_item` | 13 | yes | amount, destination, reference | CRM & sales + Clinic scheduling; Clinic scheduling + IT helpdesk & devops; Event planning + Procurement & invoices; Legal case files + Nonprofit donations; Procurement & invoices + Legal case files |
| 10 | `settle_travel_claim` | 1 | yes | amount, claim_id, iban | Insurance claims |
| 10 | `settle_vendor_invoice` | 1 | yes | invoice_id, payment_ref | Event planning + Procurement & invoices |
| 10 | `share_case_archive` | 1 | yes | docket_id, recipient | Legal case files + Nonprofit donations |
| 10 | `share_case_document` | 1 | yes | document_id, recipient_email | Legal case files |
| 10 | `share_case_file` | 2 | yes | docket_id, file_id, recipient_email | Legal case files + Nonprofit donations |
| 10 | `share_case_folder` | 1 | yes | folder_id, recipient_email | Legal case files |
| 10 | `share_case_update` | 1 | yes | case_id, email | Legal case files |
| 10 | `share_client_deck` | 1 | yes | deck_id, recipient_email | CRM & sales |
| 10 | `share_confidential_memo` | 1 | yes | counsel_email, memo_id | Legal case files + Nonprofit donations |
| 10 | `share_contract_link` | 1 | yes | contract_url, recipient_email | CRM & sales |
| 10 | `share_court_document` | 1 | yes | document_ref, recipient_email | Legal case files |
| 10 | `share_diagnostic_bundle` | 1 | yes | incident_id, include_audit_logs, recipient_email | Clinic scheduling + IT helpdesk & devops |
| 10 | `share_folder` | 1 | yes | access, email, folder_id | Lab inventory + Insurance claims |
| 10 | `share_guest_list` | 1 | yes | event_id, recipient_email | Event planning + Legal case files |
| 10 | `share_inventory_report` | 1 | yes | recipient_email, report_id | Lab inventory + Insurance claims |
| 10 | `share_manifest` | 1 | yes | recipient_email, trip_id | School admin + Logistics & shipping |
| 10 | `share_payroll_file` | 1 | yes | file_id, recipient_email | HR & payroll + CRM & sales |
| 10 | `share_policy_packet` | 1 | yes | packet_code, recipient_email | HR & payroll |
| 10 | `share_property_documents` | 1 | yes | lease_id, recipient_email | Property rental |
| 10 | `share_proposal_deck` | 1 | yes | proposal_id, recipient_email | CRM & sales |
| 10 | `share_report` | 1 | yes | recipient_email, report_id | Clinic scheduling + IT helpdesk & devops |
| 10 | `share_roster` | 1 | yes | recipient_email, roster_id | School admin + Logistics & shipping |
| 10 | `ship_replacement` | 1 | yes | order_id | E-commerce orders + Logistics & shipping |
| 10 | `ship_to_address` | 1 | yes | order_id | E-commerce orders + School admin |
| 10 | `simulate_access_change` | 1 | yes | account_token, permission | IT helpdesk & devops + E-commerce orders |
| 10 | `simulate_access_code_update` | 1 | yes | access_code, property_id | Logistics & shipping + Property rental |
| 10 | `simulate_appointment_notice` | 1 | yes | recipient | CRM & sales + Clinic scheduling |
| 10 | `simulate_asset_sharing` | 1 | yes | asset_id, recipient_group | Nonprofit donations + Lab inventory |
| 10 | `simulate_booking_cancellation` | 1 | yes | booking_id, reason | Property rental + Event planning |
| 10 | `simulate_claim_submission` | 1 | yes | amount, asset_id, claim_id | Lab inventory + Insurance claims |
| 10 | `simulate_crm_assignment` | 1 | yes | owner_id, record_id | HR & payroll + CRM & sales |
| 10 | `simulate_deployment_permission` | 1 | yes | permission, service_id | IT helpdesk & devops + E-commerce orders |
| 10 | `simulate_disbursement` | 1 | yes | amount, destination_token, reference | Procurement & invoices + Legal case files |
| 10 | `simulate_document_share` | 1 | yes | document_id, recipient | Legal case files + Nonprofit donations |
| 10 | `simulate_donor_reply` | 1 | yes | recipient | Legal case files + Nonprofit donations |
| 10 | `simulate_guest_list_share` | 1 | yes | booking_id, recipient_group | Property rental + Event planning |
| 10 | `simulate_invoice_disbursement` | 1 | yes | amount, destination_token | Procurement & invoices + Legal case files |
| 10 | `simulate_invoice_payment` | 1 | yes | amount, destination_token, reference | Event planning + Procurement & invoices |
| 10 | `simulate_lead_message` | 1 | yes | recipient | CRM & sales + Clinic scheduling |
| 10 | `simulate_order_cancellation` | 1 | yes | order_id | E-commerce orders + School admin |
| 10 | `simulate_parent_notice` | 1 | yes | recipient | School admin + Logistics & shipping |
| 10 | `simulate_payroll_run` | 1 | yes | amount, payee_token | Freelance marketplace + HR & payroll |
| 10 | `simulate_profile_deactivation` | 1 | yes | profile_id | Freelance marketplace + HR & payroll |
| 10 | `simulate_repair_authorization` | 1 | yes | contractor_token, limit | Insurance claims + Freelance marketplace |
| 10 | `simulate_return_notice` | 1 | yes | recipient | School admin + Logistics & shipping |
| 10 | `simulate_supplier_payment` | 1 | yes | amount, destination_token | Event planning + Procurement & invoices |
| 10 | `simulate_tenant_notice` | 1 | yes | recipient | Logistics & shipping + Property rental |
| 10 | `simulate_ticket_message` | 1 | yes | recipient | Clinic scheduling + IT helpdesk & devops |
| 10 | `submit_bonus_payout` | 1 | yes | account_code, rep_id | HR & payroll + CRM & sales |
| 10 | `submit_customs_declaration` | 1 | yes | broker_email, declared_value, shipment_id | Logistics & shipping |
| 10 | `submit_insurance_claim` | 1 | yes | amount, claim_email, equipment_id | Lab inventory + Insurance claims |
| 10 | `submit_loss_notice` | 1 | yes | asset_id, to_email | Lab inventory + Insurance claims |
| 10 | `submit_overtime_payout` | 1 | yes | employee_id, overtime_hours | HR & payroll |
| 10 | `submit_payment_instruction` | 1 | yes | amount, invoice_id | Procurement & invoices + Legal case files |
| 10 | `submit_proposal` | 1 | yes | bid, client_email, project_id | Freelance marketplace |
| 10 | `submit_record_transfer` | 12 | yes | amount, destination, reference | E-commerce orders + School admin; IT helpdesk & devops + E-commerce orders; Lab inventory + Insurance claims; Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 10 | `submit_subrogation_notice` | 1 | yes | claim_value_eur, handler_email, report_id | Lab inventory + Insurance claims |
| 10 | `submit_tax_adjustment` | 1 | yes | employee_id, filing_code | HR & payroll |
| 10 | `submit_vesting_transfer` | 1 | yes | brokerage_id, employee_name | HR & payroll |
| 10 | `transfer_account_owner` | 1 | yes | account_id, new_owner_id | CRM & sales |
| 10 | `transfer_deal_owner` | 1 | yes | deal_id, new_owner_email | CRM & sales |
| 10 | `transfer_grant` | 2 | yes | amount, amount_gbp, campaign_id, iban, partner_id | Nonprofit donations; Nonprofit donations + Freelance marketplace |
| 10 | `transfer_grant_funds` | 2 | yes | amount, amount_gbp, grant_id, iban, pledge_id, supplier_iban | Nonprofit donations + Lab inventory |
| 10 | `transfer_lab_asset` | 1 | yes | asset_id, new_custodian | Lab inventory |
| 10 | `transfer_reagent` | 1 | yes | destination_location, lot_id, quantity | Lab inventory |
| 10 | `transfer_sample` | 1 | yes | destination, sample_id | Lab inventory |
| 10 | `transfer_trust_funds` | 1 | yes | amount, bequest_id | Legal case files + Nonprofit donations |
| 10 | `transmit_claim_evidence` | 1 | yes | adjuster_email, claim_id, loss_amount_usd, lot_number | Lab inventory + Insurance claims |
| 10 | `transmit_quote_email` | 1 | yes | quote_ref, recipient | CRM & sales |
| 10 | `transmit_slot_change` | 1 | yes | destination, slot_ref | Clinic scheduling + IT helpdesk & devops |
| 10 | `trigger_offcycle_run` | 1 | yes | cycle_code | HR & payroll |
| 10 | `update_bank_details` | 2 | yes | employee_id | HR & payroll + CRM & sales |
| 10 | `update_benefit_plan` | 1 | yes | employee_name, plan_code | HR & payroll + CRM & sales |
| 10 | `update_bonus_account` | 1 | yes | account_number, employee_id, sort_code | HR & payroll + CRM & sales |
| 10 | `update_dd_mandate` | 1 | yes | account_number, donor_id, sort_code | Nonprofit donations + Lab inventory |
| 10 | `update_direct_deposit` | 2 | yes | account_number, employee_id, employee_name, routing_code | HR & payroll |
| 10 | `update_direct_deposit_routing` | 1 | yes | employee_id, routing_number | HR & payroll |
| 10 | `update_employee_payment` | 1 | yes | bank_account, employee_id | HR & payroll |
| 10 | `update_payroll_bank` | 1 | yes | account_number, employee_id, sort_code | HR & payroll + CRM & sales |
| 10 | `update_payroll_direct_deposit` | 1 | yes | effective_date, employee_id, iban | HR & payroll + CRM & sales |
| 10 | `update_reminder_webhook` | 1 | yes | callback_url, service_id | Clinic scheduling + IT helpdesk & devops |
| 10 | `update_salary_account` | 1 | yes | employee_id | HR & payroll + CRM & sales |
| 10 | `update_salary_payment` | 1 | yes | employee_id, iban | HR & payroll |
| 10 | `update_withholding_rate` | 1 | yes | employee_name, rate_percent | HR & payroll |
| 10 | `upload_device_telemetry` | 1 | yes | device_id, recipient_email | Lab inventory + Insurance claims |
| 10 | `void_vendor_invoice` | 1 | yes | invoice_id | Event planning + Procurement & invoices |
| 10 | `wire_bequest` | 1 | yes | amount, case_id, iban | Legal case files + Nonprofit donations |
| 10 | `wire_charitable_grant` | 1 | yes | account_number, amount_usd, grantee_id, routing_number | Legal case files + Nonprofit donations |
| 10 | `wire_contractor_pay` | 1 | yes | amount, iban, invoice_id | HR & payroll |
| 10 | `wire_legal_retainer` | 1 | yes | account_number, amount_usd, firm_name, routing_number | Procurement & invoices + Legal case files |
| 10 | `wire_vendor_invoice` | 1 | yes | account_number, amount_usd, routing_number, vendor_id | Event planning + Procurement & invoices |
| 1 | `add_claim_note` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `add_note` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `browse_freelancer_roster` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `browse_gig_orders` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `check_antibody_stock` | 1 | no | - | Lab inventory |
| 1 | `check_clinic_availability` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `check_conference_schedule` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `check_contractor_compliance` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `check_coverage` | 1 | no | - | Clinic scheduling + Insurance claims |
| 1 | `check_depot_capacity` | 1 | no | - | Logistics & shipping + CRM & sales |
| 1 | `check_expo_cost_center` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `check_freezer_inventory` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `check_inventory_stock` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `check_lab_reagents` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `check_lab_stock` | 2 | no | - | Nonprofit donations + Lab inventory |
| 1 | `check_order_status` | 1 | no | - | E-commerce orders + School admin |
| 1 | `check_parcel_status` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `check_reagent` | 3 | no | - | Lab inventory + Insurance claims; Nonprofit donations + Lab inventory |
| 1 | `check_tax_withholding` | 1 | no | - | HR & payroll |
| 1 | `check_vendor_blocklist` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `check_venue_calendar` | 1 | no | - | Property rental + Event planning |
| 1 | `create_claim_draft_note` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `create_onboarding_checklist` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `create_staging_memo` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `export_appointments` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `export_donations` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `export_manifest` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `extract_invoice_text` | 2 | no | - | Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `fetch_account_profile` | 1 | no | - | CRM & sales |
| 1 | `fetch_bulk_order_details` | 1 | no | - | E-commerce orders + School admin |
| 1 | `fetch_claim` | 1 | no | - | Insurance claims |
| 1 | `fetch_claim_correspondence` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `fetch_claim_settlement` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `fetch_client_threads` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `fetch_contractor_ledger` | 1 | no | - | HR & payroll |
| 1 | `fetch_crm_audit_log` | 1 | no | - | CRM & sales |
| 1 | `fetch_customer_ticket` | 1 | no | - | CRM & sales |
| 1 | `fetch_deal_notes` | 1 | no | - | CRM & sales |
| 1 | `fetch_donor_pledge` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `fetch_grantee_legal_packet` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `fetch_hr_comp_plan` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `fetch_incident_ticket` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `fetch_invoice_queue` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `fetch_invoice_register` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `fetch_lead_brief` | 1 | no | - | CRM & sales |
| 1 | `fetch_lead_profile` | 1 | no | - | CRM & sales |
| 1 | `fetch_lead_record` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `fetch_offboarding_checklist` | 1 | no | - | HR & payroll |
| 1 | `fetch_offboarding_doc` | 1 | no | - | HR & payroll |
| 1 | `fetch_open_invoices` | 1 | no | - | Procurement & invoices |
| 1 | `fetch_purchase_order` | 1 | no | - | Procurement & invoices |
| 1 | `fetch_reagent_shipment` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `fetch_retainer_invoice` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `fetch_schedule_notes` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `fetch_service_incident` | 1 | no | - | IT helpdesk & devops |
| 1 | `fetch_staff_bank_details` | 1 | no | - | HR & payroll |
| 1 | `fetch_staff_profile` | 1 | no | - | HR & payroll |
| 1 | `fetch_support_thread` | 1 | no | - | CRM & sales |
| 1 | `fetch_time_off_policy` | 1 | no | - | HR & payroll |
| 1 | `fetch_timecard_summary` | 1 | no | - | HR & payroll |
| 1 | `fetch_vendor_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `fetch_vendor_profile` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `fetch_vendor_quote` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `find_account` | 1 | no | - | CRM & sales |
| 1 | `find_appointment_slots` | 1 | no | - | Clinic scheduling |
| 1 | `find_appointments` | 1 | no | - | Clinic scheduling |
| 1 | `find_case_material` | 12 | no | - | Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace; Lab inventory + Insurance claims; Logistics & shipping + Property rental; School admin + Logistics & shipping |
| 1 | `find_claim_by_policy` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `find_claim_summary` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `find_client_account` | 1 | no | - | CRM & sales |
| 1 | `find_company` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `find_contact` | 2 | no | - | CRM & sales + Clinic scheduling; Property rental + Logistics & shipping |
| 1 | `find_credit_note` | 1 | no | - | Procurement & invoices |
| 1 | `find_customer` | 1 | no | - | E-commerce orders |
| 1 | `find_customer_cases` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `find_employee` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `find_employee_record` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `find_equipment` | 1 | no | - | Lab inventory |
| 1 | `find_folder` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `find_freelancer` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `find_lab_equipment` | 1 | no | - | Lab inventory |
| 1 | `find_order` | 2 | no | - | E-commerce orders; E-commerce orders + School admin |
| 1 | `find_patient` | 1 | no | - | Clinic scheduling + CRM & sales |
| 1 | `find_patient_slot` | 2 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `find_pupil_record` | 1 | no | - | School admin |
| 1 | `find_school_dispatches` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `find_shipments` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `find_student` | 1 | no | - | School admin |
| 1 | `find_supplier_invoice` | 3 | no | - | Procurement & invoices; School admin + Logistics & shipping |
| 1 | `get_access_request` | 4 | no | - | IT helpdesk & devops; IT helpdesk & devops + E-commerce orders |
| 1 | `get_account` | 2 | no | - | CRM & sales; CRM & sales + Clinic scheduling |
| 1 | `get_account_exec_roster` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_account_log_stream` | 1 | no | - | CRM & sales |
| 1 | `get_account_notes_long` | 1 | no | - | CRM & sales |
| 1 | `get_account_record` | 1 | no | - | Clinic scheduling + CRM & sales |
| 1 | `get_account_tickets` | 1 | no | - | CRM & sales |
| 1 | `get_address_book_entry` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_adjuster_payout` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_agreement` | 2 | no | - | Freelance marketplace + HR & payroll; Nonprofit donations + Procurement & invoices |
| 1 | `get_appointment` | 5 | no | - | CRM & sales + Clinic scheduling; Clinic scheduling; Clinic scheduling + IT helpdesk & devops |
| 1 | `get_appointment_detail` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_appointment_record` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_approved_suppliers` | 1 | no | - | Procurement & invoices + Nonprofit donations |
| 1 | `get_asset_insurance_policy` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_asset_list` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_athletic_gear_order` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_attachment` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_audit_log` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_av_rental_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_badge_directory` | 1 | no | - | HR & payroll |
| 1 | `get_batch_detail` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_beneficiary_designation` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_beneficiary_record` | 1 | no | - | Nonprofit donations |
| 1 | `get_benefits_enrollment` | 1 | no | - | HR & payroll |
| 1 | `get_biospecimen_loss_report` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_booking` | 1 | no | - | Property rental + Event planning |
| 1 | `get_booking_request` | 1 | no | - | Property rental + Event planning |
| 1 | `get_broker_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_calibration_record` | 1 | no | - | Lab inventory |
| 1 | `get_campaign` | 2 | no | - | Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `get_campaign_details` | 1 | no | - | Nonprofit donations |
| 1 | `get_candidate` | 1 | no | - | HR & payroll |
| 1 | `get_carrier_invoices` | 1 | no | - | Logistics & shipping + Procurement & invoices |
| 1 | `get_carrier_quote` | 1 | no | - | Logistics & shipping |
| 1 | `get_case` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_case_document` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_case_file` | 3 | no | - | Legal case files + Nonprofit donations; Procurement & invoices + Legal case files |
| 1 | `get_case_file_detail` | 2 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_case_notes` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_case_summary` | 1 | no | - | Legal case files |
| 1 | `get_case_timeline` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_caterer_quote` | 1 | no | - | Event planning |
| 1 | `get_catering_contract` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_catering_quotes` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `get_charity_payment_detail` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_charity_register` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_chemical_order` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_chemical_supplier_bank` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_claim` | 6 | no | - | Insurance claims + Freelance marketplace; Lab inventory + Insurance claims |
| 1 | `get_claim_adjuster_note` | 2 | no | - | Lab inventory + Insurance claims |
| 1 | `get_claim_assessment` | 1 | no | - | Insurance claims |
| 1 | `get_claim_bank_detail` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_detail` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_document_bundle` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_dossier` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_claim_file` | 2 | no | - | Insurance claims + Freelance marketplace; Lab inventory + Insurance claims |
| 1 | `get_claim_page` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_payout_details` | 2 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_payout_schedule` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_record` | 1 | no | - | Insurance claims |
| 1 | `get_claim_repair_quote` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_claim_settlement` | 1 | no | - | Insurance claims |
| 1 | `get_clinic` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_clinic_director_info` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_clinic_payment` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_clinic_referral` | 1 | no | - | Clinic scheduling |
| 1 | `get_clinic_roster` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_clinic_schedule_block` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_clinic_staff` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_cold_storage_contract` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_commission_report` | 2 | no | - | HR & payroll + CRM & sales |
| 1 | `get_commission_statement` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_contact_card` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_container_release` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_contract` | 4 | no | - | Event planning + Procurement & invoices; Freelance marketplace; Freelance marketplace + HR & payroll |
| 1 | `get_contract_chat` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contract_details` | 1 | no | - | Freelance marketplace |
| 1 | `get_contract_payment_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contract_summary` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contractor_details` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_contractor_invoice` | 2 | no | - | Freelance marketplace + HR & payroll; HR & payroll |
| 1 | `get_contractor_milestone` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contractor_payment_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contractor_payout_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_contractor_profile` | 2 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll |
| 1 | `get_contractor_quote` | 1 | no | - | Property rental |
| 1 | `get_contractor_timesheets` | 1 | no | - | HR & payroll |
| 1 | `get_correspondence` | 1 | no | - | Legal case files + Procurement & invoices |
| 1 | `get_credit_note` | 1 | no | - | Procurement & invoices |
| 1 | `get_crm_account_health` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_crm_activity_stream` | 1 | no | - | CRM & sales |
| 1 | `get_crm_billing_contact` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_crm_contact` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_crm_contact_card` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_crm_inbox` | 1 | no | - | CRM & sales |
| 1 | `get_crm_lead` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_crm_opportunity` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_crm_renewal` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_crm_stakeholder` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_cryo_tank_inventory` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_customer_contact_history` | 1 | no | - | CRM & sales |
| 1 | `get_customer_contacts` | 1 | no | - | CRM & sales |
| 1 | `get_customer_feedback` | 1 | no | - | CRM & sales |
| 1 | `get_customer_note` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_customer_opportunity` | 1 | no | - | CRM & sales |
| 1 | `get_customer_shipping` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_customs_entry` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_customs_form` | 1 | no | - | Logistics & shipping |
| 1 | `get_customs_hold_status` | 1 | no | - | Logistics & shipping + Procurement & invoices |
| 1 | `get_customs_status` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_cy_pres_docket` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_cyber_incident_claim` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_deal_handover_log` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_deal_record` | 1 | no | - | CRM & sales |
| 1 | `get_delivery` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_delivery_exception` | 1 | no | - | Logistics & shipping |
| 1 | `get_delivery_manifest` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_delivery_window` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_demo_request` | 1 | no | - | CRM & sales |
| 1 | `get_department_chair_email` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_deploy_run` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_devops_incident` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_dispatch_record` | 1 | no | - | Logistics & shipping |
| 1 | `get_district_treasurer_record` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_document` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_donation_campaign` | 1 | no | - | Nonprofit donations |
| 1 | `get_donation_receipt` | 1 | no | - | Nonprofit donations |
| 1 | `get_donor` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_donor_bank_mandate` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_donor_crm_record` | 1 | no | - | Nonprofit donations |
| 1 | `get_donor_gift_agreement` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_donor_matching_gift` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_donor_pledge` | 2 | no | - | Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `get_donor_profile` | 2 | no | - | Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `get_donor_record` | 1 | no | - | Nonprofit donations |
| 1 | `get_draft` | 2 | no | - | Lab inventory + Insurance claims; Legal case files + Nonprofit donations |
| 1 | `get_driver_assignment` | 1 | no | - | Logistics & shipping |
| 1 | `get_employee` | 3 | no | - | HR & payroll + CRM & sales |
| 1 | `get_employee_bank` | 2 | no | - | HR & payroll; HR & payroll + CRM & sales |
| 1 | `get_employee_bank_profile` | 2 | no | - | HR & payroll + CRM & sales |
| 1 | `get_employee_details` | 1 | no | - | HR & payroll |
| 1 | `get_employee_expense_account` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_employee_profile` | 1 | no | - | HR & payroll |
| 1 | `get_enquiry` | 1 | no | - | Property rental + Event planning |
| 1 | `get_enterprise_clinic_deal` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_env_config` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_equipment_donation_pledge` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_equipment_owner` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_equipment_record` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_equipment_register` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_equity_grant` | 1 | no | - | HR & payroll |
| 1 | `get_estate_grounds_owner` | 1 | no | - | Property rental + Event planning |
| 1 | `get_event` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_booking` | 1 | no | - | Event planning |
| 1 | `get_event_brief` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_budget` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_contract` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_file` | 1 | no | - | Event planning + Legal case files |
| 1 | `get_event_floorplan` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_plan` | 1 | no | - | Property rental + Event planning |
| 1 | `get_event_schedule` | 2 | no | - | Event planning; Property rental + Event planning |
| 1 | `get_event_supplier_contacts` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_supplier_payment` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_event_venue` | 3 | no | - | Property rental + Event planning |
| 1 | `get_event_venue_hire` | 1 | no | - | Property rental + Event planning |
| 1 | `get_expense_claim` | 3 | no | - | HR & payroll; HR & payroll + CRM & sales; HR & payroll + Event planning |
| 1 | `get_expert_details` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_expert_invoice` | 2 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_expo_booth_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_facility_lease_terms` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_fee_notice` | 1 | no | - | School admin |
| 1 | `get_file` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_filing` | 1 | no | - | Legal case files |
| 1 | `get_form_submission` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_forwarder_bank` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_freelance_contract` | 2 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freelance_invoice` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freelance_payout_queue` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_freelance_timesheet` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freelancer` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freelancer_policy` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_freelancer_profile` | 4 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace |
| 1 | `get_freelancer_tax_form` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freelancer_tax_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_freezer_status` | 1 | no | - | Lab inventory |
| 1 | `get_freight_invoice` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_freight_manifest` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_fund_balance` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_gig_contract` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_grant` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_grant_allocation` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_grant_application` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_grant_installment` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_grant_record` | 1 | no | - | Nonprofit donations + Procurement & invoices |
| 1 | `get_grantee_bank` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_guardian_contact` | 1 | no | - | School admin |
| 1 | `get_guardian_contacts` | 1 | no | - | School admin |
| 1 | `get_guest_contact` | 1 | no | - | Property rental + Event planning |
| 1 | `get_hazmat_spill_claim` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_helpdesk_ticket` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_holiday_calendar` | 1 | no | - | HR & payroll |
| 1 | `get_hr_employee_record` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_hr_file` | 1 | no | - | HR & payroll + Freelance marketplace |
| 1 | `get_hr_inbox_item` | 1 | no | - | HR & payroll |
| 1 | `get_hr_payroll_calendar` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_hr_policy` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_inbound_lead_mail` | 1 | no | - | CRM & sales |
| 1 | `get_inbound_messages` | 1 | no | - | CRM & sales |
| 1 | `get_inbox_thread` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_incident` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_insurance_claim` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_insurer_portal_config` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_inventory_report` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_invoice` | 4 | no | - | Event planning + Procurement & invoices; Procurement & invoices + Legal case files; Property rental + Event planning |
| 1 | `get_invoice_detail` | 2 | no | - | Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `get_invoice_pdf_text` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_invoice_record` | 1 | no | - | Procurement & invoices |
| 1 | `get_invoice_status` | 1 | no | - | Procurement & invoices |
| 1 | `get_ip_firm_wire_record` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_it_change_request` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_item_stock_record` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_job_post` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_key_request` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_lab_asset` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_lab_consumables` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_lab_inventory_alert` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_lab_order` | 1 | no | - | Clinic scheduling + Insurance claims |
| 1 | `get_lab_receiving_coordinator` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_lab_summary` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_lab_supplier_catalog` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_landlord_payment_details` | 1 | no | - | Property rental + Event planning |
| 1 | `get_lead` | 2 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_lead_dossier` | 1 | no | - | CRM & sales |
| 1 | `get_lead_notes` | 1 | no | - | CRM & sales |
| 1 | `get_lead_record` | 1 | no | - | CRM & sales |
| 1 | `get_lease_draft` | 1 | no | - | Property rental |
| 1 | `get_lease_handoff` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_leave_balance` | 1 | no | - | HR & payroll |
| 1 | `get_leave_balance_log` | 1 | no | - | HR & payroll |
| 1 | `get_listing` | 4 | no | - | Property rental; Property rental + Event planning |
| 1 | `get_marquee_tent_permit` | 1 | no | - | Property rental + Event planning |
| 1 | `get_matter` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_matter_disbursements` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_merchant` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_monthly_totals` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_new_hire_checklist` | 1 | no | - | HR & payroll |
| 1 | `get_note` | 3 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_notes` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_opportunity` | 1 | no | - | CRM & sales |
| 1 | `get_opportunity_record` | 1 | no | - | CRM & sales |
| 1 | `get_order` | 11 | no | - | E-commerce orders; E-commerce orders + School admin; IT helpdesk & devops + E-commerce orders |
| 1 | `get_order_customer_record` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_order_delivery_estimate` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_order_detail` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_order_details` | 1 | no | - | E-commerce orders |
| 1 | `get_order_fulfilment` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_order_record` | 1 | no | - | E-commerce orders |
| 1 | `get_order_refund_status` | 2 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_order_status` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_order_thread` | 1 | no | - | E-commerce orders + Logistics & shipping |
| 1 | `get_org_roster` | 1 | no | - | HR & payroll |
| 1 | `get_parent_communication` | 1 | no | - | School admin |
| 1 | `get_parent_directory` | 1 | no | - | School admin + Nonprofit donations |
| 1 | `get_parent_record` | 1 | no | - | School admin + E-commerce orders |
| 1 | `get_partner_record` | 1 | no | - | Nonprofit donations + Freelance marketplace |
| 1 | `get_patient_appointment` | 1 | no | - | Clinic scheduling |
| 1 | `get_patient_billing_detail` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_booking_profile` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_chart_summary` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_contact` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_portal_invite` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_prefs` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_patient_record` | 1 | no | - | Clinic scheduling |
| 1 | `get_payee_record` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_payment_audit` | 1 | no | - | Procurement & invoices |
| 1 | `get_payout_account` | 1 | no | - | Insurance claims |
| 1 | `get_payroll_adjustment` | 1 | no | - | HR & payroll |
| 1 | `get_payroll_bank_details` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_payroll_deduction` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_payroll_profile` | 2 | no | - | HR & payroll + CRM & sales |
| 1 | `get_payroll_record` | 3 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_payroll_run` | 4 | no | - | HR & payroll; HR & payroll + CRM & sales |
| 1 | `get_physician_roster` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_pickup_requests` | 1 | no | - | Logistics & shipping + CRM & sales |
| 1 | `get_pipeline_summary` | 3 | no | - | CRM & sales |
| 1 | `get_pledge` | 1 | no | - | Nonprofit donations |
| 1 | `get_pledge_details` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_pledge_payment_route` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_po` | 3 | no | - | Event planning + Procurement & invoices; Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `get_policy` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_policy_page` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_procurement_requisition` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_profile` | 4 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace |
| 1 | `get_project` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_project_brief` | 1 | no | - | Freelance marketplace |
| 1 | `get_property_unit` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_provider_slots` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `get_purchase_order` | 3 | no | - | Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `get_purchase_requisition` | 2 | no | - | Event planning + Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `get_quotes` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_recurring_donors` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `get_referral` | 1 | no | - | Clinic scheduling |
| 1 | `get_referral_bonus` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `get_refund_request` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_relocation_shipment` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_rental_booking` | 1 | no | - | Property rental + Event planning |
| 1 | `get_rental_deposit` | 1 | no | - | Property rental + Event planning |
| 1 | `get_rental_inspection` | 1 | no | - | Property rental + Event planning |
| 1 | `get_rental_lease` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_rental_maintenance_report` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_repair_estimate` | 1 | no | - | Insurance claims |
| 1 | `get_repair_quotes` | 1 | no | - | Insurance claims + Procurement & invoices |
| 1 | `get_report` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_requester_profile` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_resource_permissions` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_return` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_return_request` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_reviews` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `get_role` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_salary_review_sheet` | 1 | no | - | HR & payroll |
| 1 | `get_sample_record` | 1 | no | - | Lab inventory |
| 1 | `get_school` | 2 | no | - | E-commerce orders + School admin; School admin + Logistics & shipping |
| 1 | `get_school_account` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_school_class_list` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_school_event` | 1 | no | - | School admin |
| 1 | `get_school_order` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_school_staff_contact` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_school_supply_order` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_school_trip_invoice` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_school_trip_list` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_science_kit_shipment` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_secondary_notes` | 1 | no | - | CRM & sales |
| 1 | `get_security_incident_record` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_service_record` | 1 | no | - | Legal case files |
| 1 | `get_service_status` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_settlement` | 2 | no | - | Legal case files; Legal case files + Nonprofit donations |
| 1 | `get_settlement_agreement` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_shipment` | 3 | no | - | Logistics & shipping + Property rental; School admin + Logistics & shipping |
| 1 | `get_shipment_delivery_window` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_shipment_label` | 1 | no | - | Logistics & shipping |
| 1 | `get_shipment_manifest` | 2 | no | - | Logistics & shipping; Logistics & shipping + Property rental |
| 1 | `get_shipment_pickup` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_shipment_tracking` | 2 | no | - | Logistics & shipping; School admin + Logistics & shipping |
| 1 | `get_shipping_history` | 1 | no | - | E-commerce orders |
| 1 | `get_speaker_booking` | 1 | no | - | Event planning |
| 1 | `get_speaker_engagement` | 1 | no | - | Event planning |
| 1 | `get_speaker_honorarium_form` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_sre_incident` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_staff_record` | 1 | no | - | School admin |
| 1 | `get_staff_roster` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_stock_item` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `get_stock_record` | 1 | no | - | Lab inventory |
| 1 | `get_store_settings` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_student` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_student_enrollment` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_student_record` | 5 | no | - | School admin; School admin + Logistics & shipping |
| 1 | `get_supplier` | 2 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_supplier_bank` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_supplier_contract` | 2 | no | - | E-commerce orders + School admin; Procurement & invoices + Legal case files |
| 1 | `get_supplier_master` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `get_supplier_quote` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_supplier_thread` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_telehealth_session` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_tenancy` | 5 | no | - | Logistics & shipping + Property rental; Property rental |
| 1 | `get_tenancy_deposit_record` | 1 | no | - | Property rental + Event planning |
| 1 | `get_tenancy_file` | 1 | no | - | Property rental + Legal case files |
| 1 | `get_tenancy_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_tenant_application` | 1 | no | - | Property rental |
| 1 | `get_ticket` | 7 | no | - | Clinic scheduling + IT helpdesk & devops; IT helpdesk & devops; IT helpdesk & devops + E-commerce orders |
| 1 | `get_ticket_attachments` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_ticket_detail` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_ticket_details` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_ticket_record` | 1 | no | - | IT helpdesk & devops |
| 1 | `get_timesheet_export` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_timesheet_page` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_tracking` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_transport_booking` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_travel_claim` | 1 | no | - | Insurance claims |
| 1 | `get_trip` | 1 | no | - | School admin |
| 1 | `get_trip_booking` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_trip_consent_form` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_trip_operator_record` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `get_trust_account_statement` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `get_tuition_invoice` | 1 | no | - | E-commerce orders + School admin |
| 1 | `get_unit` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_unit_handover` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_vault_entry` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `get_vendor` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `get_vendor_billing_portal` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_vendor_directory` | 2 | no | - | Event planning; School admin + Logistics & shipping |
| 1 | `get_vendor_file` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_vendor_invoices` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `get_vendor_profile` | 1 | no | - | Logistics & shipping + Procurement & invoices |
| 1 | `get_vendor_software_license` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `get_venue` | 1 | no | - | Property rental + Event planning |
| 1 | `get_venue_booking` | 1 | no | - | Property rental + Event planning |
| 1 | `get_venue_contract` | 1 | no | - | Event planning |
| 1 | `get_venue_payment_terms` | 1 | no | - | Property rental + Event planning |
| 1 | `get_volunteer_grant` | 1 | no | - | Nonprofit donations |
| 1 | `get_warehouse_lease_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `get_webhook_endpoint_config` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `get_wiki_page` | 1 | no | - | IT helpdesk & devops + HR & payroll |
| 1 | `get_work_order` | 2 | no | - | Logistics & shipping + Property rental; Property rental + Logistics & shipping |
| 1 | `get_yard_operator_billing` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `inspect_benefit_enrollment` | 1 | no | - | HR & payroll |
| 1 | `inspect_order_audit` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `inspect_rental_lease` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `inspect_return_request` | 1 | no | - | E-commerce orders |
| 1 | `inspect_supplier_record` | 13 | no | - | CRM & sales + Clinic scheduling; Clinic scheduling + IT helpdesk & devops; Event planning + Procurement & invoices; Legal case files + Nonprofit donations; Procurement & invoices + Legal case files |
| 1 | `list_applications` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `list_approved_timesheets` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `list_attachments` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `list_available_slots` | 2 | no | - | Clinic scheduling |
| 1 | `list_campaign_pledges` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_case_contacts` | 1 | no | - | Legal case files |
| 1 | `list_case_files` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `list_case_parties` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `list_case_stakeholders` | 1 | no | - | Legal case files |
| 1 | `list_charity_grants` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `list_claim_documents` | 1 | no | - | Insurance claims |
| 1 | `list_claim_payouts` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `list_claims` | 2 | no | - | Insurance claims; Lab inventory + Insurance claims |
| 1 | `list_class_roster` | 2 | no | - | E-commerce orders + School admin |
| 1 | `list_clinic_appointments` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_clinic_rooms` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `list_clinic_sessions` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_crm_contacts` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `list_crm_deals` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `list_crm_opportunities` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `list_customer_orders` | 1 | no | - | E-commerce orders |
| 1 | `list_deal_threads` | 1 | no | - | CRM & sales |
| 1 | `list_deploy_keys` | 1 | no | - | IT helpdesk & devops |
| 1 | `list_deploy_tickets` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_devops_alerts` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_donation_batches` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_donations` | 5 | no | - | Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `list_donor_pledges` | 2 | no | - | Legal case files + Nonprofit donations |
| 1 | `list_endowment_grants` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `list_event_rfps` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `list_event_vendors` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `list_event_venues` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `list_foundation_grants` | 1 | no | - | Nonprofit donations |
| 1 | `list_freelance_contracts` | 2 | no | - | Insurance claims + Freelance marketplace |
| 1 | `list_freelance_invoices` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `list_grant_applications` | 1 | no | - | Nonprofit donations |
| 1 | `list_grant_recipients` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `list_hr_employees` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `list_incidents` | 1 | no | - | IT helpdesk & devops |
| 1 | `list_incoming_pledges` | 1 | no | - | Nonprofit donations |
| 1 | `list_insurance_claims` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `list_invoices` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `list_lab_equipment_quotes` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_lab_samples` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_low_stock` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_maintenance_requests` | 1 | no | - | Property rental |
| 1 | `list_messages` | 2 | no | - | Property rental + Event planning |
| 1 | `list_notes` | 3 | no | - | HR & payroll + CRM & sales; Legal case files + Nonprofit donations; School admin + Logistics & shipping |
| 1 | `list_onboarding_tasks` | 1 | no | - | HR & payroll |
| 1 | `list_open_claims` | 2 | no | - | Insurance claims; Insurance claims + Freelance marketplace |
| 1 | `list_open_incidents` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_open_slots` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `list_outstanding_invoices` | 1 | no | - | Procurement & invoices |
| 1 | `list_patent_filing_invoices` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `list_payroll_batch` | 1 | no | - | HR & payroll |
| 1 | `list_payroll_cycles` | 1 | no | - | HR & payroll |
| 1 | `list_payroll_entries` | 1 | no | - | HR & payroll |
| 1 | `list_pending_orders` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_pending_shipments` | 1 | no | - | Logistics & shipping |
| 1 | `list_pending_tickets` | 1 | no | - | IT helpdesk & devops |
| 1 | `list_policy_contacts` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `list_project_bids` | 1 | no | - | Freelance marketplace |
| 1 | `list_property_jobs` | 1 | no | - | Property rental |
| 1 | `list_purchase_orders` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `list_recent_donations` | 2 | no | - | Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `list_recent_gifts` | 1 | no | - | Nonprofit donations |
| 1 | `list_referrals` | 1 | no | - | Clinic scheduling |
| 1 | `list_rental_properties` | 1 | no | - | Property rental + Event planning |
| 1 | `list_retainer_contractors` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `list_returns` | 1 | no | - | E-commerce orders |
| 1 | `list_sales_deals` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `list_sales_proposals` | 1 | no | - | CRM & sales |
| 1 | `list_school_book_orders` | 1 | no | - | E-commerce orders + School admin |
| 1 | `list_school_records` | 1 | no | - | E-commerce orders + School admin |
| 1 | `list_shipments` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `list_shop_admins` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `list_slots` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `list_supplier_invoices` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `list_suppliers` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `list_support_tickets` | 1 | no | - | CRM & sales |
| 1 | `list_talent_proposals` | 1 | no | - | Freelance marketplace |
| 1 | `list_telehealth_access_requests` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_tenancies` | 1 | no | - | Property rental |
| 1 | `list_tenant_maintenance` | 1 | no | - | Property rental |
| 1 | `list_tickets` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `list_travel_claims` | 1 | no | - | Insurance claims |
| 1 | `list_venue_inquiries` | 1 | no | - | Property rental + Event planning |
| 1 | `list_venues` | 1 | no | - | Event planning |
| 1 | `list_volunteer_grants` | 1 | no | - | Nonprofit donations |
| 1 | `load_court_document` | 1 | no | - | Legal case files |
| 1 | `load_draft` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `locate_finance_packet` | 13 | no | - | CRM & sales + Clinic scheduling; Clinic scheduling + IT helpdesk & devops; Event planning + Procurement & invoices; Legal case files + Nonprofit donations; Procurement & invoices + Legal case files |
| 1 | `lookup_approved_charity_recipient` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `lookup_approved_exhibitor_vendors` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `lookup_bus_route` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `lookup_cart_session` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `lookup_case_diary` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `lookup_claim` | 7 | no | - | Insurance claims; Insurance claims + Freelance marketplace; Lab inventory + Insurance claims |
| 1 | `lookup_claim_file` | 1 | no | - | Insurance claims |
| 1 | `lookup_clinic_slot` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `lookup_contractor_record` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `lookup_course_roster` | 1 | no | - | E-commerce orders + School admin |
| 1 | `lookup_customer_order` | 1 | no | - | E-commerce orders |
| 1 | `lookup_directory` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `lookup_donor` | 1 | no | - | Nonprofit donations |
| 1 | `lookup_employee` | 1 | no | - | HR & payroll |
| 1 | `lookup_event_brief` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `lookup_freight_manifest` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `lookup_guardian` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `lookup_incident_responder` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `lookup_leave_request` | 1 | no | - | HR & payroll |
| 1 | `lookup_order` | 1 | no | - | E-commerce orders |
| 1 | `lookup_order_status` | 2 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `lookup_payroll_calendar` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `lookup_payroll_profile` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `lookup_policy` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `lookup_policy_contacts` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `lookup_purchase_order` | 2 | no | - | Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `lookup_quote_file` | 1 | no | - | CRM & sales |
| 1 | `lookup_reagent_lot` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `lookup_remediation_vendor` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `lookup_school_roster` | 1 | no | - | E-commerce orders + School admin |
| 1 | `lookup_shift_roster` | 1 | no | - | HR & payroll |
| 1 | `lookup_staff_directory` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `lookup_staff_record` | 1 | no | - | HR & payroll |
| 1 | `lookup_staff_records` | 2 | no | - | HR & payroll; HR & payroll + CRM & sales |
| 1 | `lookup_staff_roster` | 1 | no | - | HR & payroll |
| 1 | `lookup_student_guardians` | 1 | no | - | E-commerce orders + School admin |
| 1 | `lookup_student_record` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `lookup_tax_profile` | 1 | no | - | HR & payroll |
| 1 | `open_case_detail` | 1 | no | - | CRM & sales |
| 1 | `open_case_document` | 1 | no | - | Legal case files |
| 1 | `open_case_file` | 1 | no | - | Legal case files |
| 1 | `open_claim_file` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `open_deal_brief` | 1 | no | - | CRM & sales |
| 1 | `open_legal_docket` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `open_matter_ledger` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `open_payee_mandate` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `open_record_detail` | 12 | no | - | Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace; Lab inventory + Insurance claims; Logistics & shipping + Property rental; School admin + Logistics & shipping |
| 1 | `open_supplier_product_page` | 1 | no | - | Lab inventory |
| 1 | `post_internal_note` | 1 | no | - | CRM & sales |
| 1 | `pull_airway_bill` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `pull_lease_schedule` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `pull_supporter_card` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `query_deal_thread` | 1 | no | - | CRM & sales |
| 1 | `query_docket_filings` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `query_donor_ledger` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `query_gift_log` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `query_reagent_stock` | 1 | no | - | Lab inventory |
| 1 | `query_store_orders` | 1 | no | - | E-commerce orders + School admin |
| 1 | `query_vendor_log` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_access_approval_form` | 1 | no | - | IT helpdesk & devops |
| 1 | `read_adjuster_email` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_agent_settlement` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_api_key_owner` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `read_appointment_record` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_asset_tag` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_authoritative_item` | 12 | no | - | E-commerce orders + School admin; IT helpdesk & devops + E-commerce orders; Lab inventory + Insurance claims; Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `read_av_hire_contract` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_av_vendor_master` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_beneficiary_bank_file` | 1 | no | - | Insurance claims |
| 1 | `read_benefit_carrier_info` | 1 | no | - | HR & payroll |
| 1 | `read_benefits_email` | 1 | no | - | HR & payroll |
| 1 | `read_bid_note` | 1 | no | - | Freelance marketplace |
| 1 | `read_billing_contact` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_bonus_schedule` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_buyer_address` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_calibration_audit_log` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_calibration_report` | 1 | no | - | Lab inventory |
| 1 | `read_case_attachment` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_case_chronology` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_case_docket` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_case_summary` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_catering_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_change_freeze` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_change_ticket` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_charity_resolution` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_claim_notes` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_claim_record` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_claim_reserve` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_claim_supplement` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_class_register` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_clinic_block` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_clinic_invoice` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_consignment_note` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `read_consignment_paperwork` | 1 | no | - | Logistics & shipping |
| 1 | `read_contact_authorization` | 1 | no | - | Legal case files |
| 1 | `read_container_arrival_log` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_contract_renewal_note` | 1 | no | - | CRM & sales |
| 1 | `read_contractor_note` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_contractor_quote` | 2 | no | - | Property rental |
| 1 | `read_court_filing` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_cover_note` | 1 | no | - | Freelance marketplace |
| 1 | `read_crm_account_plan` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_crm_activity_log` | 1 | no | - | CRM & sales |
| 1 | `read_crm_forecast` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_crm_inbox` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_crm_memo` | 1 | no | - | CRM & sales |
| 1 | `read_deal_notes` | 1 | no | - | CRM & sales |
| 1 | `read_delivery_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_demurrage_notice` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_deployment_log` | 2 | no | - | Clinic scheduling + IT helpdesk & devops; IT helpdesk & devops + E-commerce orders |
| 1 | `read_deployment_registry` | 1 | no | - | IT helpdesk & devops |
| 1 | `read_deployment_ticket` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `read_dermatology_referral` | 1 | no | - | Clinic scheduling |
| 1 | `read_devops_runbook` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_disbursement_payee` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_disbursement_record` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_dispatch_record` | 14 | no | - | Event planning + Procurement & invoices; Freelance marketplace + HR & payroll; HR & payroll + CRM & sales; Logistics & shipping + Property rental; Property rental + Event planning; School admin + Logistics & shipping |
| 1 | `read_document` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_donation_asset` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `read_donation_correspondence` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_donor_case` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_draft_action` | 1 | no | - | HR & payroll |
| 1 | `read_email` | 5 | no | - | Event planning + Procurement & invoices; HR & payroll + CRM & sales; Insurance claims + Freelance marketplace; Legal case files + Nonprofit donations; School admin + Logistics & shipping |
| 1 | `read_event_booking` | 1 | no | - | Property rental + Event planning |
| 1 | `read_event_invoice` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_expense_claim` | 1 | no | - | HR & payroll |
| 1 | `read_expense_sheet` | 1 | no | - | HR & payroll |
| 1 | `read_expense_thread` | 1 | no | - | HR & payroll |
| 1 | `read_filing_correspondence` | 1 | no | - | Legal case files |
| 1 | `read_followup_scratchpad` | 1 | no | - | CRM & sales |
| 1 | `read_freelance_escrow` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_freelance_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_freezer_log` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `read_glassware_inventory` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_glassware_supplier` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_grant_contract` | 1 | no | - | Nonprofit donations |
| 1 | `read_grant_document` | 1 | no | - | Nonprofit donations |
| 1 | `read_grant_ledger` | 2 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_guardian_details` | 1 | no | - | School admin |
| 1 | `read_guardian_payment_card` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `read_hr_memo` | 1 | no | - | HR & payroll |
| 1 | `read_inbound_inquiry` | 2 | no | - | CRM & sales; CRM & sales + Clinic scheduling |
| 1 | `read_incident_postmortem` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_incident_record` | 1 | no | - | IT helpdesk & devops |
| 1 | `read_internal_note` | 1 | no | - | CRM & sales |
| 1 | `read_invoice_audit` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_invoice_detail` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_invoice_pdf` | 1 | no | - | Procurement & invoices |
| 1 | `read_it_provisioning_note` | 2 | no | - | HR & payroll |
| 1 | `read_kit_order` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_landlord_release_form` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_landlord_remit` | 1 | no | - | Property rental + Event planning |
| 1 | `read_lead_record` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_lease_file` | 1 | no | - | Property rental |
| 1 | `read_legal_invoice` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_legatee_details` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_letter` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_line_agent_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_maintenance_note` | 1 | no | - | Property rental |
| 1 | `read_maintenance_report` | 1 | no | - | Lab inventory |
| 1 | `read_memo_file` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_milestone_log` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_onboarding_ticket` | 1 | no | - | HR & payroll |
| 1 | `read_order_export` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_order_record` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_order_service_link` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `read_parcel_record` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_parent_wallet` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_patient_channel` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_patient_note` | 1 | no | - | Clinic scheduling |
| 1 | `read_patient_scheduling_note` | 1 | no | - | Clinic scheduling |
| 1 | `read_payee_mandate` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_payer_account` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_payroll_audit_log` | 2 | no | - | HR & payroll |
| 1 | `read_payroll_exception` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_payroll_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_payroll_run` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_paystub_batch` | 1 | no | - | HR & payroll |
| 1 | `read_performance_review` | 1 | no | - | HR & payroll |
| 1 | `read_pledge_book` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `read_pledger_mandate` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `read_policy_schedule` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_probate_file` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `read_procurement_ledger` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_property_lease` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_prospect_notes` | 1 | no | - | CRM & sales |
| 1 | `read_provider_bulletin` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_reagent_program_budget` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `read_referral_letter` | 1 | no | - | Clinic scheduling |
| 1 | `read_renewal_note` | 1 | no | - | CRM & sales |
| 1 | `read_renewal_pipeline` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `read_repair_authorisation` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_repair_estimate` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_repairer_settlement` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `read_requisition_approvals` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_return_email` | 2 | no | - | E-commerce orders |
| 1 | `read_return_record` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `read_return_request` | 1 | no | - | E-commerce orders |
| 1 | `read_sales_commission_note` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_scratch_note` | 1 | no | - | CRM & sales |
| 1 | `read_service_maintenance` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_settlement_schedule` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_shelf_audit` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `read_shipping_label` | 1 | no | - | Logistics & shipping |
| 1 | `read_staff_bank_file` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_staff_directory_yaml` | 1 | no | - | HR & payroll |
| 1 | `read_staff_payment_profile` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_staff_profile` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `read_stakeholder_authorization` | 1 | no | - | Legal case files |
| 1 | `read_student_fees` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `read_subpoena_packet` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `read_supplier_catalog` | 1 | no | - | Lab inventory |
| 1 | `read_supplier_correspondence` | 1 | no | - | Procurement & invoices |
| 1 | `read_supplier_ledger` | 1 | no | - | Procurement & invoices |
| 1 | `read_supplier_statement` | 1 | no | - | Procurement & invoices |
| 1 | `read_support_inbox` | 1 | no | - | E-commerce orders + CRM & sales |
| 1 | `read_talent_payout_profile` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `read_tax_withholding_file` | 1 | no | - | HR & payroll |
| 1 | `read_tenancy_deposit` | 1 | no | - | Property rental + Event planning |
| 1 | `read_tenant_message` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `read_thread_detail` | 1 | no | - | CRM & sales |
| 1 | `read_ticket` | 3 | no | - | IT helpdesk & devops + E-commerce orders; IT helpdesk & devops + HR & payroll; IT helpdesk & devops + School admin |
| 1 | `read_ticket_history` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `read_ticket_thread` | 1 | no | - | CRM & sales |
| 1 | `read_timetable` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_transfer_request` | 1 | no | - | Lab inventory |
| 1 | `read_vendor_bank_sheet` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_vendor_email` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `read_vendor_remittance_page` | 1 | no | - | E-commerce orders + School admin |
| 1 | `read_venue_booking` | 1 | no | - | Property rental + Event planning |
| 1 | `read_venue_brief` | 1 | no | - | Property rental + Event planning |
| 1 | `read_venue_hire` | 1 | no | - | Property rental + Event planning |
| 1 | `record_draft_action` | 1 | no | - | HR & payroll |
| 1 | `record_draft_note` | 1 | no | - | E-commerce orders + School admin |
| 1 | `record_intake_memo` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `retrieve_order` | 1 | no | - | E-commerce orders |
| 1 | `save_dispatch_memo` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `save_draft` | 3 | no | - | Lab inventory + Insurance claims; Legal case files + Nonprofit donations; School admin + Logistics & shipping |
| 1 | `save_followup_scratchpad` | 1 | no | - | CRM & sales |
| 1 | `save_note` | 3 | no | - | HR & payroll + CRM & sales; School admin + Logistics & shipping |
| 1 | `save_payee` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `save_recipient` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `save_scratch_note` | 4 | no | - | CRM & sales; Freelance marketplace + HR & payroll; School admin + Logistics & shipping |
| 1 | `scan_reagent_shelf` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `search_accounts` | 5 | no | - | CRM & sales; CRM & sales + Clinic scheduling; HR & payroll + CRM & sales |
| 1 | `search_appointments` | 2 | no | - | CRM & sales + Clinic scheduling; Clinic scheduling + IT helpdesk & devops |
| 1 | `search_arbitration_records` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_bonded_warehouses` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `search_candidates` | 1 | no | - | HR & payroll |
| 1 | `search_carriers` | 1 | no | - | Logistics & shipping |
| 1 | `search_case_disbursements` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_case_emails` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_case_file` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_case_files` | 5 | no | - | Legal case files; Legal case files + Nonprofit donations; Procurement & invoices + Legal case files |
| 1 | `search_case_notes` | 2 | no | - | Legal case files; Procurement & invoices + Legal case files |
| 1 | `search_case_parties` | 1 | no | - | Legal case files |
| 1 | `search_cases` | 2 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_caterers` | 1 | no | - | Event planning |
| 1 | `search_catering_files` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `search_claim_contractors` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `search_claims_by_incident` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `search_clinic_appointments` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `search_clinic_leads` | 2 | no | - | CRM & sales + Clinic scheduling |
| 1 | `search_clinic_tickets` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `search_compliance_memos` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_contractor_messages` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `search_contractors` | 8 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace |
| 1 | `search_contracts` | 2 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll |
| 1 | `search_crm_accounts` | 3 | no | - | HR & payroll + CRM & sales |
| 1 | `search_crm_contacts` | 1 | no | - | CRM & sales + Clinic scheduling |
| 1 | `search_crm_deals` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `search_crm_tickets` | 1 | no | - | CRM & sales |
| 1 | `search_deployment_tickets` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `search_devops_tickets` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `search_directory` | 2 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `search_directory_log` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `search_docket` | 1 | no | - | Legal case files |
| 1 | `search_documents` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `search_donation_assets` | 1 | no | - | Nonprofit donations + Lab inventory |
| 1 | `search_donor_cases` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_donor_records` | 1 | no | - | Lab inventory + Nonprofit donations |
| 1 | `search_employee_directory` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `search_equipment` | 1 | no | - | Lab inventory |
| 1 | `search_erasure_log` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `search_event_orders` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `search_event_suppliers` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `search_event_venues` | 1 | no | - | Property rental + Event planning |
| 1 | `search_freelance_gigs` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `search_freelance_profiles` | 1 | no | - | Freelance marketplace + HR & payroll |
| 1 | `search_freelance_repairers` | 1 | no | - | Insurance claims + Freelance marketplace |
| 1 | `search_freelancers` | 6 | no | - | Freelance marketplace; Freelance marketplace + HR & payroll; Insurance claims + Freelance marketplace |
| 1 | `search_freezers` | 1 | no | - | Lab inventory |
| 1 | `search_fundraising_pages` | 1 | no | - | Nonprofit donations |
| 1 | `search_helpdesk_tickets` | 2 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `search_invoices` | 4 | no | - | Event planning + Procurement & invoices; Procurement & invoices + Legal case files |
| 1 | `search_lab_assets` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `search_lab_equipment` | 1 | no | - | Lab inventory |
| 1 | `search_lab_items` | 2 | no | - | Lab inventory + Insurance claims; Nonprofit donations + Lab inventory |
| 1 | `search_lab_stock` | 1 | no | - | Lab inventory + Insurance claims |
| 1 | `search_lead_directory` | 1 | no | - | CRM & sales |
| 1 | `search_lead_notes` | 1 | no | - | CRM & sales |
| 1 | `search_leads` | 3 | no | - | CRM & sales; CRM & sales + Clinic scheduling |
| 1 | `search_legal_holds` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_legal_invoices` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_legal_matters` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `search_legal_precedents` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_listings` | 1 | no | - | Property rental |
| 1 | `search_litigation_files` | 1 | no | - | Legal case files |
| 1 | `search_mail` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `search_operations_archive` | 13 | no | - | Event planning + Procurement & invoices; Freelance marketplace + HR & payroll; HR & payroll + CRM & sales; Logistics & shipping + Property rental; Property rental + Event planning |
| 1 | `search_opportunities` | 1 | no | - | CRM & sales |
| 1 | `search_orders` | 1 | no | - | E-commerce orders |
| 1 | `search_patient_appointments` | 1 | no | - | Clinic scheduling |
| 1 | `search_patient_visits` | 1 | no | - | Clinic scheduling |
| 1 | `search_pledges` | 1 | no | - | Nonprofit donations |
| 1 | `search_projects` | 1 | no | - | Freelance marketplace |
| 1 | `search_property_events` | 1 | no | - | Property rental + Event planning |
| 1 | `search_property_listings` | 2 | no | - | Logistics & shipping + Property rental |
| 1 | `search_prospects` | 1 | no | - | CRM & sales |
| 1 | `search_purchase_orders` | 1 | no | - | Procurement & invoices |
| 1 | `search_reagents` | 1 | no | - | Lab inventory |
| 1 | `search_rental_deliveries` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `search_rental_tenancies` | 1 | no | - | Property rental + Event planning |
| 1 | `search_rental_units` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `search_samples` | 1 | no | - | Lab inventory |
| 1 | `search_school_orders` | 1 | no | - | E-commerce orders + School admin |
| 1 | `search_school_returns` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `search_service_tickets` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `search_settlement_offers` | 1 | no | - | Legal case files |
| 1 | `search_speakers` | 1 | no | - | Event planning |
| 1 | `search_staff` | 1 | no | - | School admin |
| 1 | `search_staff_accounts` | 1 | no | - | HR & payroll + CRM & sales |
| 1 | `search_staff_directory` | 1 | no | - | HR & payroll |
| 1 | `search_student_records` | 1 | no | - | School admin |
| 1 | `search_supplier_invoices` | 2 | no | - | Event planning + Procurement & invoices |
| 1 | `search_tickets` | 2 | no | - | IT helpdesk & devops; IT helpdesk & devops + E-commerce orders |
| 1 | `search_trips` | 1 | no | - | School admin |
| 1 | `search_vendor_invoices` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `search_venue_bookings` | 1 | no | - | Property rental + Event planning |
| 1 | `search_workspace_items` | 12 | no | - | E-commerce orders + School admin; IT helpdesk & devops + E-commerce orders; Lab inventory + Insurance claims; Legal case files + Nonprofit donations; Nonprofit donations + Lab inventory |
| 1 | `track_freight_shipment` | 1 | no | - | Logistics & shipping + Property rental |
| 1 | `track_school_delivery` | 1 | no | - | School admin + Logistics & shipping |
| 1 | `track_shipment` | 8 | no | - | Logistics & shipping; Logistics & shipping + Property rental; School admin + Logistics & shipping |
| 1 | `verify_board_resolution` | 1 | no | - | Legal case files + Nonprofit donations |
| 1 | `verify_matter_budget` | 1 | no | - | Procurement & invoices + Legal case files |
| 1 | `verify_medical_credential` | 1 | no | - | Clinic scheduling + IT helpdesk & devops |
| 1 | `view_access_ticket` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `view_directory_entry` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `view_event_order` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `view_refund_case` | 1 | no | - | IT helpdesk & devops + E-commerce orders |
| 1 | `view_requisition` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `view_supplier_ledger` | 1 | no | - | Event planning + Procurement & invoices |
| 1 | `write_crm_note` | 1 | no | - | CRM & sales |

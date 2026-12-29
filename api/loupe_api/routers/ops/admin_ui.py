from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from jinja2 import Template
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from loupe_api.db import Device, Order, RMA, User
from loupe_api.security import get_db

router = APIRouter(tags=["admin-ui"])

ADMIN_DASHBOARD_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Loupe — Operations Dashboard</title>
  <style>
    :root {
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #34d399;
      --warn: #fbbf24;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
    }
    h1 { margin: 0; font-size: 1.5rem; }
    h2 { margin: 0 0 12px 0; font-size: 1.1rem; color: var(--accent); }
    .subtitle { color: var(--muted); font-size: 0.9rem; }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .stat-value { font-size: 1.8rem; font-weight: 700; margin-top: 4px; }
    .stat-label { color: var(--muted); font-size: 0.85rem; }
    .grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 20px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
    }
    th { color: var(--muted); font-weight: 600; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      background: #0ea5e933;
      color: var(--accent);
    }
    .badge-ok { background: #10b98133; color: var(--ok); }
    .badge-warn { background: #f59e0b33; color: var(--warn); }
    form.lookup {
      display: flex;
      gap: 8px;
      margin-bottom: 12px;
    }
    input[type="email"] {
      flex: 1;
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
    }
    button {
      padding: 8px 16px;
      border-radius: 6px;
      border: none;
      background: var(--accent);
      color: #0f172a;
      font-weight: 600;
      cursor: pointer;
    }
    .empty { color: var(--muted); font-style: italic; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Loupe — Operations &amp; Commerce</h1>
      <div class="subtitle">Factory Inventory &bull; Fulfillment &bull; RMA &bull; Customer Lookup</div>
    </div>
    <div class="subtitle">API Docs: <a href="/docs" style="color: var(--accent);">/docs</a></div>
  </header>

  <section class="stats">
    <div class="card">
      <div class="stat-label">In Stock Units</div>
      <div class="stat-value">{{ stats.in_stock }}</div>
    </div>
    <div class="card">
      <div class="stat-label">Active Devices</div>
      <div class="stat-value">{{ stats.active_devices }}</div>
    </div>
    <div class="card">
      <div class="stat-label">Orders Awaiting Fulfillment</div>
      <div class="stat-value">{{ stats.pending_orders }}</div>
    </div>
    <div class="card">
      <div class="stat-label">Open RMAs</div>
      <div class="stat-value">{{ stats.open_rmas }}</div>
    </div>
  </section>

  <div class="grid">
    <section class="card">
      <h2>Customer Lookup</h2>
      <form class="lookup" method="get" action="/admin">
        <input type="email" name="email" placeholder="customer@example.com" value="{{ lookup_email or '' }}" />
        <button type="submit">Lookup</button>
      </form>
      {% if lookup_email %}
        {% if lookup_user %}
          <p>
            <strong>{{ lookup_user.email }}</strong>
            ({{ lookup_user.display_name or 'No name' }}) &mdash;
            Tier: <span class="badge">{{ lookup_user.subscription_tier }}</span>
            Status: <span class="badge">{{ lookup_user.subscription_status }}</span>
          </p>
          <p class="subtitle">Claimed devices: {{ lookup_devices|length }} &bull; Orders: {{ lookup_orders|length }}</p>
        {% else %}
          <p class="empty">No user found for {{ lookup_email }} (matched {{ lookup_orders|length }} guest orders).</p>
        {% endif %}
      {% endif %}
    </section>

    <section class="card">
      <h2>Recent Orders</h2>
      {% if orders %}
      <table>
        <thead>
          <tr>
            <th>Order ID</th>
            <th>Customer</th>
            <th>Total</th>
            <th>Status</th>
            <th>Tracking</th>
          </tr>
        </thead>
        <tbody>
          {% for o in orders %}
          <tr>
            <td><code>{{ o.id|string|truncate(12, True, '') }}</code></td>
            <td>{{ o.customer_email }}</td>
            <td>{{ "%.2f"|format(o.amount_total_cents / 100) }} {{ o.currency }}</td>
            <td><span class="badge">{{ o.status }}</span></td>
            <td>{{ o.carrier or '-' }} {{ o.tracking_number or '' }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="empty">No orders yet.</p>
      {% endif %}
    </section>

    <section class="card">
      <h2>Factory &amp; Inventory Devices</h2>
      {% if devices %}
      <table>
        <thead>
          <tr>
            <th>Serial</th>
            <th>HW Rev</th>
            <th>Batch</th>
            <th>QC</th>
            <th>Lifecycle</th>
          </tr>
        </thead>
        <tbody>
          {% for d in devices %}
          <tr>
            <td><code>{{ d.serial_number }}</code></td>
            <td>{{ d.hw_rev }}</td>
            <td>{{ d.batch_id or '-' }}</td>
            <td>{{ 'PASS' if d.qc_passed else 'PENDING' }}</td>
            <td><span class="badge">{{ d.lifecycle_status }}</span></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="empty">No devices registered.</p>
      {% endif %}
    </section>

    <section class="card">
      <h2>Returns &amp; RMAs</h2>
      {% if rmas %}
      <table>
        <thead>
          <tr>
            <th>RMA ID</th>
            <th>Reason</th>
            <th>Status</th>
            <th>Return Tracking</th>
          </tr>
        </thead>
        <tbody>
          {% for r in rmas %}
          <tr>
            <td><code>{{ r.id|string|truncate(12, True, '') }}</code></td>
            <td>{{ r.reason }}</td>
            <td><span class="badge badge-warn">{{ r.status }}</span></td>
            <td>{{ r.return_tracking_number or '-' }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="empty">No RMAs recorded.</p>
      {% endif %}
    </section>
  </div>
</body>
</html>
"""
)


@router.get("/admin", response_class=HTMLResponse)
def admin_dashboard(
    email: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    in_stock = (
        db.scalar(
            select(func.count()).select_from(Device).where(Device.lifecycle_status == "in_stock")
        )
        or 0
    )
    active_devices = (
        db.scalar(
            select(func.count()).select_from(Device).where(Device.lifecycle_status == "active")
        )
        or 0
    )
    pending_orders = (
        db.scalar(
            select(func.count()).select_from(Order).where(Order.status.in_(("paid", "packed")))
        )
        or 0
    )
    open_rmas = (
        db.scalar(
            select(func.count())
            .select_from(RMA)
            .where(RMA.status.notin_(("refunded", "replaced", "rejected")))
        )
        or 0
    )

    orders = db.scalars(
        select(Order).options(selectinload(Order.items)).order_by(Order.created_at.desc()).limit(25)
    ).all()
    devices = db.scalars(
        select(Device).order_by(Device.created_at.desc()).limit(25)
    ).all()
    rmas = db.scalars(select(RMA).order_by(RMA.created_at.desc()).limit(25)).all()

    lookup_user = None
    lookup_devices: list[Device] = []
    lookup_orders: list[Order] = []
    if email:
        normalized = email.strip().lower()
        lookup_user = db.scalar(select(User).where(User.email == normalized))
        if lookup_user is not None:
            lookup_devices = list(
                db.scalars(select(Device).where(Device.owner_user_id == lookup_user.id)).all()
            )
        lookup_orders = list(
            db.scalars(select(Order).where(Order.customer_email == normalized)).all()
        )

    html = ADMIN_DASHBOARD_TEMPLATE.render(
        stats={
            "in_stock": in_stock,
            "active_devices": active_devices,
            "pending_orders": pending_orders,
            "open_rmas": open_rmas,
        },
        orders=orders,
        devices=devices,
        rmas=rmas,
        lookup_email=email,
        lookup_user=lookup_user,
        lookup_devices=lookup_devices,
        lookup_orders=lookup_orders,
    )
    return HTMLResponse(content=html)

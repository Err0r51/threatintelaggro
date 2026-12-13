(() => {
  const MAX_TREEMAP_TILES = 30;
  const BARS_PAGE_LIMIT = 20;

  const uiState = {
    viewMode: 'treemap',
    objTab: 'cves',
    aiTab: 'stage',
    matrixPair: 'vi',
    activeSeries: new Set(['all', 'critical', 'novel', 'existing']),
    tailOpen: false
  };

  function escapeHtml(text) {
    return String(text)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function layoutTreemap(items) {
    const weight = item => Math.max(1, Number(item.count) || 1);
    const worst = (row, shortSide, scale) => {
      if (!row.length || shortSide <= 0) return Infinity;
      const areas = row.map(item => weight(item) * scale);
      const rowArea = areas.reduce((sum, area) => sum + area, 0);
      const largest = Math.max(...areas);
      const smallest = Math.min(...areas);
      return Math.max(
        (shortSide * shortSide * largest) / (rowArea * rowArea),
        (rowArea * rowArea) / (shortSide * shortSide * smallest)
      );
    };

    const placed = [];
    let remaining = [...items];
    let left = 0, top = 0, width = 100, height = 100;
    let remainingWeight = remaining.reduce((sum, item) => sum + weight(item), 0);

    while (remaining.length) {
      if (remaining.length === 1) {
        placed.push({ item: remaining[0], left, top, width, height });
        break;
      }

      const scale = (width * height) / remainingWeight;
      const shortSide = Math.min(width, height);
      const row = [remaining[0]];
      let rowWeight = weight(row[0]);
      while (row.length < remaining.length) {
        const candidate = remaining[row.length];
        if (worst([...row, candidate], shortSide, scale) > worst(row, shortSide, scale)) break;
        row.push(candidate);
        rowWeight += weight(candidate);
      }

      const rowArea = rowWeight * scale;
      if (width >= height) {
        const stripWidth = rowArea / height;
        let tileTop = top;
        row.forEach(item => {
          const tileHeight = (weight(item) * scale) / stripWidth;
          placed.push({ item, left, top: tileTop, width: stripWidth, height: tileHeight });
          tileTop += tileHeight;
        });
        left += stripWidth;
        width = Math.max(0, width - stripWidth);
      } else {
        const stripHeight = rowArea / width;
        let tileLeft = left;
        row.forEach(item => {
          const tileWidth = (weight(item) * scale) / stripHeight;
          placed.push({ item, left: tileLeft, top, width: tileWidth, height: stripHeight });
          tileLeft += tileWidth;
        });
        top += stripHeight;
        height = Math.max(0, height - stripHeight);
      }

      remaining = remaining.slice(row.length);
      remainingWeight -= rowWeight;
    }

    return placed;
  }

  function initialize() {
    const root = document.querySelector('[data-filter-panel="insights"]');
    if (!root) return;

    const dataScript = root.querySelector('#insights-entity-data');
    let entities = [];
    if (dataScript) {
      try {
        entities = JSON.parse(dataScript.textContent || '[]');
      } catch {
        entities = [];
      }
    }
    const entityByKey = new Map(entities.map(entity => [entity.key, entity]));

    const map = root.querySelector('[data-entity-map]');
    const mapEmpty = root.querySelector('[data-entity-map-empty]');
    const barsWrap = root.querySelector('[data-entity-bars]');
    const barsList = root.querySelector('[data-entity-bars-list]');
    const tailContainer = root.querySelector('[data-long-tail-container]');
    const tailToggle = root.querySelector('[data-long-tail-toggle]');
    const tailSummary = root.querySelector('[data-long-tail-summary]');
    const tailChevron = root.querySelector('[data-long-tail-chevron]');
    const tailDrawer = root.querySelector('[data-long-tail-drawer]');

    const searchInput = root.querySelector('[data-entity-search]');
    const clearButton = root.querySelector('[data-clear-entity-filter]');
    const statusMessage = root.querySelector('[data-entity-filter-message]');
    const relatedArticles = root.querySelector('[data-related-articles]');
    const relatedGraph = root.querySelector('[data-related-graph]');
    const inspector = {
      swatch: root.querySelector('[data-inspector-swatch]'),
      category: root.querySelector('[data-inspector-category]'),
      name: root.querySelector('[data-inspector-name]'),
      count: root.querySelector('[data-inspector-count]')
    };

    let selectedKey = null;
    let hoveredEntity = null;
    let focusedEntity = null;

    function renderInspector() {
      const entity = hoveredEntity || focusedEntity || (selectedKey ? entityByKey.get(selectedKey) : null);
      if (!entity) {
        if (inspector.swatch) inspector.swatch.className = 'entity-inspector-swatch';
        if (inspector.category) inspector.category.textContent = 'ENTITY DETAILS';
        if (inspector.name) inspector.name.textContent = 'Hover, focus, or select a tile to inspect or pivot.';
        if (inspector.count) inspector.count.textContent = '';
        if (!selectedKey) {
          if (relatedArticles) relatedArticles.hidden = true;
          if (relatedGraph) relatedGraph.hidden = true;
        }
        return;
      }

      if (inspector.swatch) inspector.swatch.className = `entity-inspector-swatch insight-category-${entity.cat}`;
      if (inspector.category) inspector.category.textContent = entity.catLabel;
      if (inspector.name) inspector.name.textContent = entity.name;
      if (inspector.count) {
        inspector.count.textContent = `${Number(entity.count).toLocaleString()} ${entity.count === 1 ? 'ARTICLE' : 'ARTICLES'}`;
      }
      if (relatedArticles && entity.inboxHref) {
        relatedArticles.href = entity.inboxHref;
        relatedArticles.hidden = false;
      }
      if (relatedGraph && entity.graphHref) {
        relatedGraph.href = entity.graphHref;
        relatedGraph.hidden = false;
      }
    }

    function getFilteredEntities() {
      const enabled = new Set([...root.querySelectorAll('[data-entity-toggle]:checked')].map(t => t.dataset.entityToggle));
      if (selectedKey && entityByKey.has(selectedKey) && !enabled.has(entityByKey.get(selectedKey).cat)) {
        selectedKey = null;
      }
      const selected = selectedKey ? entityByKey.get(selectedKey) : null;
      const related = selected ? new Set(selected.related || []) : null;
      const query = (searchInput?.value || '').trim().toLowerCase();

      return {
        enabled,
        selected,
        query,
        items: entities.filter(entity => {
          if (!enabled.has(entity.cat)) return false;
          if (selected && entity.key !== selected.key && !(entity.cat !== selected.cat && related.has(entity.key))) {
            return false;
          }
          if (query && !entity.name.toLowerCase().includes(query) && !entity.catLabel.toLowerCase().includes(query)) {
            return false;
          }
          return true;
        })
      };
    }

    function renderTreemap(filtered) {
      if (!map) return;
      [...map.querySelectorAll('.entity-tile')].forEach(el => el.remove());

      if (filtered.length === 0) {
        if (mapEmpty) mapEmpty.hidden = false;
        return;
      }
      if (mapEmpty) mapEmpty.hidden = true;

      const top = filtered.slice(0, MAX_TREEMAP_TILES);
      const remainder = filtered.length - top.length;
      const layoutInput = [...top];
      if (remainder > 0) {
        const topWeight = top.reduce((sum, item) => sum + Math.max(1, Number(item.count) || 1), 0);
        layoutInput.push({
          key: '__other__',
          cat: 'other',
          catLabel: 'LONG TAIL',
          name: `+${remainder} other entities`,
          count: Math.max(1, Math.round(topWeight * 0.14)),
          isOther: true,
          otherCount: remainder
        });
      }

      const tiles = layoutTreemap(layoutInput);
      const fragment = document.createDocumentFragment();
      tiles.forEach(({ item, left, top: topPct, width, height }) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.style.left = `calc(${left.toFixed(3)}% + 2px)`;
        btn.style.top = `calc(${topPct.toFixed(3)}% + 2px)`;
        btn.style.width = `calc(${width.toFixed(3)}% - 4px)`;
        btn.style.height = `calc(${height.toFixed(3)}% - 4px)`;

        if (item.isOther) {
          btn.className = 'entity-tile insight-category-other';
          btn.dataset.otherTile = 'true';
          btn.title = `Click to browse ${item.otherCount} remaining long-tail entities`;
          btn.setAttribute('aria-label', `Show ${item.otherCount} remaining long-tail entities in ranked list`);
          btn.innerHTML =
            `<span class="entity-tile-category">LONG TAIL</span>` +
            `<span class="entity-tile-name">${escapeHtml(item.name)}</span>` +
            `<span class="entity-tile-count">OPEN LIST →</span>`;
          btn.addEventListener('click', () => {
            uiState.viewMode = 'bars';
            uiState.tailOpen = true;
            refresh();
            searchInput?.focus();
          });
        } else {
          const isSelected = item.key === selectedKey;
          btn.className = `entity-tile insight-category-${item.cat}${isSelected ? ' is-selected' : ''}`;
          btn.dataset.entityKey = item.key;
          btn.setAttribute('aria-pressed', String(isSelected));
          btn.title = `${item.catLabel}: ${item.name} · ${item.count} unique articles`;
          btn.setAttribute('aria-label', `${item.catLabel}: ${item.name}, ${item.count} unique articles`);
          btn.innerHTML =
            `<span class="entity-tile-category">${escapeHtml(item.catLabel)}</span>` +
            `<span class="entity-tile-name">${escapeHtml(item.name)}</span>` +
            `<span class="entity-tile-count">${Number(item.count).toLocaleString()} ${item.count === 1 ? 'ARTICLE' : 'ARTICLES'}</span>`;
          btn.addEventListener('pointerenter', () => { hoveredEntity = item; renderInspector(); });
          btn.addEventListener('pointerleave', () => { hoveredEntity = null; renderInspector(); });
          btn.addEventListener('focus', () => { focusedEntity = item; renderInspector(); });
          btn.addEventListener('blur', () => { focusedEntity = null; renderInspector(); });
          btn.addEventListener('click', () => {
            selectedKey = selectedKey === item.key ? null : item.key;
            refresh();
          });
        }
        fragment.appendChild(btn);
      });

      map.insertBefore(fragment, mapEmpty || null);
    }

    function renderBars(filtered, query) {
      if (!barsList) return;
      const limit = query ? 60 : BARS_PAGE_LIMIT;
      const shown = filtered.slice(0, limit);
      const maxCount = Math.max(1, ...shown.map(item => Number(item.count) || 1));

      if (!shown.length) {
        barsList.innerHTML = `<div class="entity-bars-empty">No matching entities for the current filter combination.</div>`;
      } else {
        barsList.innerHTML = shown.map((item, idx) => {
          const pct = Math.max(4, Math.round((item.count / maxCount) * 100));
          const isSelected = item.key === selectedKey;
          const followedPill = item.followed ? `<span class="entity-followed-pill">FOLLOWED</span>` : '';
          const delta = item.isNew
            ? `<span class="insight-new-badge">NEW</span>`
            : (item.change > 0 ? `<span class="insight-change-positive">+${item.change}</span>` : '');
          return `
            <button type="button" class="entity-bar-row insight-category-${escapeHtml(item.cat)}${isSelected ? ' is-selected' : ''}" data-bar-key="${escapeHtml(item.key)}" aria-pressed="${isSelected}">
              <span class="entity-bar-rank">${idx + 1}</span>
              <span class="entity-bar-cat"><span class="category-swatch" aria-hidden="true"></span><span>${escapeHtml(item.catLabel)}</span></span>
              <span class="entity-bar-name"><span>${escapeHtml(item.name)}</span>${followedPill}</span>
              <span class="entity-bar-track"><i style="width:${pct}%"></i></span>
              <span class="entity-bar-metrics">${delta}<strong>${Number(item.count).toLocaleString()}</strong></span>
            </button>
          `;
        }).join('');

        barsList.querySelectorAll('[data-bar-key]').forEach(btn => {
          const item = entityByKey.get(btn.dataset.barKey);
          btn.addEventListener('pointerenter', () => { if (item) { hoveredEntity = item; renderInspector(); } });
          btn.addEventListener('pointerleave', () => { hoveredEntity = null; renderInspector(); });
          btn.addEventListener('focus', () => { if (item) { focusedEntity = item; renderInspector(); } });
          btn.addEventListener('blur', () => { focusedEntity = null; renderInspector(); });
          btn.addEventListener('click', () => {
            selectedKey = selectedKey === btn.dataset.barKey ? null : btn.dataset.barKey;
            refresh();
          });
        });
      }

      if (tailContainer && tailSummary && tailDrawer && tailChevron) {
        const rest = filtered.slice(limit);
        if (!rest.length || query) {
          tailContainer.hidden = true;
        } else {
          tailContainer.hidden = false;
          tailSummary.textContent = `+ ${rest.length} long-tail entities (${rest[rest.length - 1].count}–${rest[0].count} articles)`;
          tailDrawer.hidden = !uiState.tailOpen;
          tailChevron.textContent = uiState.tailOpen ? 'HIDE ▴' : 'SHOW MORE ▾';
          tailToggle?.setAttribute('aria-expanded', String(uiState.tailOpen));

          const drawerSample = rest.slice(0, 80);
          tailDrawer.innerHTML =
            `<div class="entity-long-tail-chips">` +
            drawerSample.map(item =>
              `<button type="button" class="entity-tail-chip insight-category-${escapeHtml(item.cat)}" data-tail-key="${escapeHtml(item.key)}">` +
              `<span class="category-swatch" aria-hidden="true"></span><span>${escapeHtml(item.name)}</span><span class="entity-tail-count">${item.count}</span></button>`
            ).join('') +
            `</div>` +
            (rest.length > drawerSample.length
              ? `<p class="entity-tail-note">Showing first ${drawerSample.length} of ${rest.length}. Use the filter box above to find any entity.</p>`
              : '');

          tailDrawer.querySelectorAll('[data-tail-key]').forEach(chip => {
            chip.addEventListener('click', () => {
              selectedKey = chip.dataset.tailKey;
              refresh();
            });
          });
        }
      }
    }

    function syncMatrixFocus(selected) {
      const related = selected ? new Set(selected.related || []) : null;
      root.querySelectorAll('[data-matrix-panel] tbody tr').forEach(row => {
        if (!selected) {
          row.classList.remove('is-dimmed');
          return;
        }
        const rowMatches = row.dataset.entityKey === selected.key || related.has(row.dataset.entityKey);
        row.classList.toggle('is-dimmed', !rowMatches);
      });
    }

    function syncFollowedChips() {
      root.querySelectorAll('[data-followed-chip]').forEach(chip => {
        chip.classList.toggle('is-active', chip.dataset.followedChip === selectedKey);
      });
    }

    function syncViewButtons() {
      const isTreemap = uiState.viewMode === 'treemap';
      if (map) map.hidden = !isTreemap;
      if (barsWrap) barsWrap.hidden = isTreemap;
      root.querySelectorAll('[data-volume-view]').forEach(btn => {
        const active = btn.dataset.volumeView === uiState.viewMode;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', String(active));
      });
    }

    function refresh() {
      syncViewButtons();
      const { selected, query, items } = getFilteredEntities();
      if (uiState.viewMode === 'treemap') {
        renderTreemap(items);
      } else {
        renderBars(items, query);
      }
      if (clearButton) clearButton.hidden = !selected && !query;
      if (statusMessage) {
        statusMessage.textContent = selected
          ? `${selected.catLabel}: ${selected.name} — showing directly co-mentioned entities (${items.length} visible).`
          : (uiState.viewMode === 'treemap'
              ? `Showing top ${Math.min(MAX_TREEMAP_TILES, items.length)} of ${items.length} matching entities. Select any tile to focus co-mentions.`
              : `Showing ranked entities (${items.length} matching). Click any row to focus co-mentions.`);
      }
      syncFollowedChips();
      syncMatrixFocus(selected);
      renderInspector();
    }

    // Wire volume view switcher
    root.querySelectorAll('[data-volume-view]').forEach(btn => {
      btn.addEventListener('click', () => {
        uiState.viewMode = btn.dataset.volumeView === 'bars' ? 'bars' : 'treemap';
        refresh();
      });
    });

    // Wire category toggles, search, clear, long-tail toggle, watched chips
    root.querySelectorAll('[data-entity-toggle]').forEach(toggle => toggle.addEventListener('change', refresh));
    searchInput?.addEventListener('input', refresh);
    clearButton?.addEventListener('click', () => {
      selectedKey = null;
      if (searchInput) searchInput.value = '';
      refresh();
    });
    tailToggle?.addEventListener('click', () => {
      uiState.tailOpen = !uiState.tailOpen;
      refresh();
    });
    root.querySelectorAll('[data-followed-chip]').forEach(chip => {
      chip.addEventListener('click', () => {
        const key = chip.dataset.followedChip;
        selectedKey = selectedKey === key ? null : key;
        refresh();
      });
    });

    // Wire multi-line activity toggles and hover readout
    const activityReadout = root.querySelector('[data-activity-readout]');
    function syncActivitySeries() {
      root.querySelectorAll('[data-activity-series]').forEach(cb => {
        cb.checked = uiState.activeSeries.has(cb.dataset.activitySeries);
        const group = root.querySelector(`[data-series-group="${cb.dataset.activitySeries}"]`);
        if (group) group.style.display = cb.checked ? '' : 'none';
      });
    }
    root.querySelectorAll('[data-activity-series]').forEach(cb => {
      cb.addEventListener('change', () => {
        if (cb.checked) uiState.activeSeries.add(cb.dataset.activitySeries);
        else uiState.activeSeries.delete(cb.dataset.activitySeries);
        syncActivitySeries();
      });
    });
    syncActivitySeries();

    root.querySelectorAll('[data-activity-bucket]').forEach(rect => {
      const updateReadout = () => {
        if (!activityReadout) return;
        activityReadout.textContent = `${rect.dataset.range}: ${rect.dataset.all} all · ${rect.dataset.critical} critical · ${rect.dataset.novel} novel/IOC · ${rect.dataset.existing} existing`;
      };
      rect.addEventListener('pointerenter', updateReadout);
      rect.addEventListener('focus', updateReadout);
    });

    // Wire Threat Objects tabs
    function syncObjTabs() {
      root.querySelectorAll('[data-obj-tab]').forEach(btn => {
        const active = btn.dataset.objTab === uiState.objTab;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', String(active));
      });
      root.querySelectorAll('[data-obj-panel]').forEach(panel => {
        panel.hidden = panel.dataset.objPanel !== uiState.objTab;
      });
    }
    root.querySelectorAll('[data-obj-tab]').forEach(btn => {
      btn.addEventListener('click', () => {
        uiState.objTab = btn.dataset.objTab;
        syncObjTabs();
      });
    });
    syncObjTabs();

    // Wire AI Telemetry breakdown tabs
    function syncAiTabs() {
      root.querySelectorAll('[data-ai-tab]').forEach(btn => {
        const active = btn.dataset.aiTab === uiState.aiTab;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', String(active));
      });
      root.querySelectorAll('[data-ai-panel]').forEach(panel => {
        panel.hidden = panel.dataset.aiPanel !== uiState.aiTab;
      });
    }
    root.querySelectorAll('[data-ai-tab]').forEach(btn => {
      btn.addEventListener('click', () => {
        uiState.aiTab = btn.dataset.aiTab;
        syncAiTabs();
      });
    });
    syncAiTabs();

    // Wire Bipartite Matrix pair tabs + cell hover crosshairs
    const matrixReadout = root.querySelector('[data-matrix-readout]');
    function syncMatrixPair() {
      root.querySelectorAll('[data-matrix-pair]').forEach(btn => {
        const active = btn.dataset.matrixPair === uiState.matrixPair;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', String(active));
      });
      root.querySelectorAll('[data-matrix-panel]').forEach(panel => {
        panel.hidden = panel.dataset.matrixPanel !== uiState.matrixPair;
      });
    }
    root.querySelectorAll('[data-matrix-pair]').forEach(btn => {
      btn.addEventListener('click', () => {
        uiState.matrixPair = btn.dataset.matrixPair;
        syncMatrixPair();
        if (matrixReadout) matrixReadout.textContent = 'Hover a cell to inspect pair overlap';
      });
    });
    syncMatrixPair();

    root.querySelectorAll('[data-matrix-table]').forEach(table => {
      const clearCrosshair = () => {
        table.querySelectorAll('.is-row-hover, .is-col-hover').forEach(el => {
          el.classList.remove('is-row-hover', 'is-col-hover');
        });
      };
      table.addEventListener('pointerleave', () => {
        clearCrosshair();
        if (matrixReadout) matrixReadout.textContent = 'Hover a cell to inspect pair overlap';
      });
      table.querySelectorAll('[data-matrix-cell]').forEach(cell => {
        cell.addEventListener('pointerenter', () => {
          clearCrosshair();
          const r = cell.dataset.rowIdx;
          const c = cell.dataset.colIdx;
          table.querySelector(`tr[data-matrix-row="${r}"]`)?.classList.add('is-row-hover');
          table.querySelectorAll(`[data-matrix-col="${c}"], td[data-col-idx="${c}"]`).forEach(el => el.classList.add('is-col-hover'));
          if (matrixReadout) {
            const count = Number(cell.dataset.count || 0);
            matrixReadout.textContent = count > 0
              ? `${cell.dataset.rowName} × ${cell.dataset.colName}: ${count} shared ${count === 1 ? 'article' : 'articles'} (click opens Inbox)`
              : `${cell.dataset.rowName} × ${cell.dataset.colName}: 0 shared articles`;
          }
        });
      });
    });

    refresh();
  }

  document.addEventListener('DOMContentLoaded', initialize);
  document.addEventListener('review-filter-updated', initialize);
})();

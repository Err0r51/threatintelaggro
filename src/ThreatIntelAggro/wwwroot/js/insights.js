(() => {

    function initialize() {
      const map = document.querySelector('[data-entity-map]');
      if (!map) return;
      const tiles = [...map.querySelectorAll('[data-entity-key]')];
      const clearButton = document.querySelector('[data-clear-entity-filter]');
      const status = document.querySelector('[data-entity-filter-message]');
      const relatedArticles = document.querySelector('[data-related-articles]');
      const inspector = {
        swatch: document.querySelector('[data-inspector-swatch]'),
        category: document.querySelector('[data-inspector-category]'),
        name: document.querySelector('[data-inspector-name]'),
        count: document.querySelector('[data-inspector-count]')
      };
      let selectedKey = null;
      let hoveredTile = null;
      let focusedTile = null;

      function layout(items) {
        const weight = tile => Math.max(1, Number(tile.dataset.articleCount));
        const place = (tile, left, top, width, height) => {
          tile.style.left = `calc(${left}% + 2px)`;
          tile.style.top = `calc(${top}% + 2px)`;
          tile.style.width = `calc(${width}% - 4px)`;
          tile.style.height = `calc(${height}% - 4px)`;
        };
        const worst = (row, shortSide, scale) => {
          if (!row.length || shortSide <= 0) return Infinity;
          const areas = row.map(tile => weight(tile) * scale);
          const rowArea = areas.reduce((sum, area) => sum + area, 0);
          const largest = Math.max(...areas), smallest = Math.min(...areas);
          return Math.max(shortSide * shortSide * largest / (rowArea * rowArea),
            rowArea * rowArea / (shortSide * shortSide * smallest));
        };

        let remaining = [...items];
        let left = 0, top = 0, width = 100, height = 100;
        let remainingWeight = remaining.reduce((sum, tile) => sum + weight(tile), 0);
        while (remaining.length) {
          if (remaining.length === 1) {
            place(remaining[0], left, top, width, height);
            break;
          }

          const scale = width * height / remainingWeight;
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
            row.forEach(tile => {
              const tileHeight = weight(tile) * scale / stripWidth;
              place(tile, left, tileTop, stripWidth, tileHeight);
              tileTop += tileHeight;
            });
            left += stripWidth;
            width = Math.max(0, width - stripWidth);
          } else {
            const stripHeight = rowArea / width;
            let tileLeft = left;
            row.forEach(tile => {
              const tileWidth = weight(tile) * scale / stripHeight;
              place(tile, tileLeft, top, tileWidth, stripHeight);
              tileLeft += tileWidth;
            });
            top += stripHeight;
            height = Math.max(0, height - stripHeight);
          }
          remaining = remaining.slice(row.length);
          remainingWeight -= rowWeight;
        }
      }

      function renderInspector() {
        const tile = (hoveredTile && !hoveredTile.hidden ? hoveredTile : null) ||
          (focusedTile && !focusedTile.hidden ? focusedTile : null) ||
          tiles.find(item => item.dataset.entityKey === selectedKey);
        if (!tile) {
          inspector.swatch.className = 'entity-inspector-swatch';
          inspector.category.textContent = 'ENTITY DETAILS';
          inspector.name.textContent = 'Hover, focus, or select a tile to identify it.';
          inspector.count.textContent = '';
          return;
        }
        inspector.swatch.className = `entity-inspector-swatch insight-category-${tile.dataset.entityCategory}`;
        inspector.category.textContent = tile.dataset.entityCategoryLabel;
        inspector.name.textContent = tile.dataset.entityName;
        const count = Number(tile.dataset.articleCount);
        inspector.count.textContent = `${count.toLocaleString()} ${count === 1 ? 'ARTICLE' : 'ARTICLES'}`;
      }

      function refresh() {
        const enabled = new Set([...document.querySelectorAll('[data-entity-toggle]:checked')].map(toggle => toggle.dataset.entityToggle));
        let selected = tiles.find(tile => tile.dataset.entityKey === selectedKey);
        if (selected && !enabled.has(selected.dataset.entityCategory)) {
          selectedKey = null;
          selected = null;
        }
        const related = selected ? new Set(JSON.parse(selected.dataset.entityRelated)) : null;
        const visible = tiles.filter(tile => {
          const categoryVisible = enabled.has(tile.dataset.entityCategory);
          const matchesSelection = !selected || tile === selected ||
            (tile.dataset.entityCategory !== selected.dataset.entityCategory && related.has(tile.dataset.entityKey));
          const show = categoryVisible && matchesSelection;
          tile.hidden = !show;
          tile.classList.toggle('is-selected', tile === selected);
          tile.setAttribute('aria-pressed', String(tile === selected));
          return show;
        });
        layout(visible);
        map.querySelector('[data-entity-map-empty]').hidden = visible.length > 0 || enabled.size > 0;

        const matrixHeaders = [...document.querySelectorAll('[data-matrix-category-head]')];
        matrixHeaders.forEach(head => {
          head.hidden = !enabled.has(head.dataset.matrixCategoryHead) ||
            (!!selected && head.dataset.entityKey !== selectedKey && !related.has(head.dataset.entityKey));
        });
        document.querySelectorAll('tbody tr[data-matrix-row-category]').forEach(row => {
          const rowMatches = enabled.has(row.dataset.matrixRowCategory) &&
            (!selected || row.dataset.entityKey === selectedKey || related.has(row.dataset.entityKey));
          row.hidden = !rowMatches;
          [...row.cells].slice(1).forEach((cell, index) => {
            const head = matrixHeaders[index];
            cell.hidden = !rowMatches || !head || head.hidden;
          });
        });
        clearButton.hidden = !selected;
        relatedArticles.hidden = !selected;
        renderInspector();
        status.textContent = selected
          ? `${selected.querySelector('.entity-tile-category').textContent}: ${selected.querySelector('.entity-tile-name').textContent} — showing directly co-mentioned entities.`
          : 'Select an entity to focus the map on its co-mentioned entities. Category colors identify the entity type.';
        if (selected) {
          relatedArticles.href = selected.dataset.articlesHref;
          relatedArticles.setAttribute('aria-label', `Show articles mentioning ${selected.querySelector('.entity-tile-name').textContent}`);
        }
      }

      tiles.forEach(tile => {
        tile.addEventListener('pointerenter', () => { hoveredTile = tile; renderInspector(); });
        tile.addEventListener('pointerleave', () => { hoveredTile = null; renderInspector(); });
        tile.addEventListener('focus', () => { focusedTile = tile; renderInspector(); });
        tile.addEventListener('blur', () => { focusedTile = null; renderInspector(); });
        tile.addEventListener('click', () => {
          selectedKey = selectedKey === tile.dataset.entityKey ? null : tile.dataset.entityKey;
          refresh();
        });
      });
      clearButton.addEventListener('click', () => { selectedKey = null; refresh(); });
      document.querySelectorAll('[data-entity-toggle]').forEach(toggle => toggle.addEventListener('change', refresh));
      refresh();
    }

  document.addEventListener('DOMContentLoaded', initialize);
  document.addEventListener('review-filter-updated', initialize);
})();

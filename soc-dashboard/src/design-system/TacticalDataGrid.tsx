import type { ReactNode } from "react";

export interface GridColumn<T> {
  key: string;
  header: string;
  width?: string;
  render: (row: T) => ReactNode;
}

export interface TacticalDataGridProps<T> {
  columns: GridColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string | null;
  emptyMessage?: string;
}

export function TacticalDataGrid<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  selectedKey,
  emptyMessage = "NO RECORDS MATCH ACTIVE FILTERS",
}: TacticalDataGridProps<T>) {
  return (
    <div className="overflow-x-auto border border-[#1f2533] bg-[#07090d]">
      <table className="w-full border-collapse text-left text-xs hud-mono">
        <thead>
          <tr className="border-b border-[#1f2533] bg-[#11151d] text-[10px] uppercase tracking-[0.14em] text-[#9aa4b8]">
            {columns.map((col) => (
              <th key={col.key} className="px-3 py-2 font-semibold whitespace-nowrap" style={{ width: col.width }}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#151821]">
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-4 py-8 text-center text-[11px] tracking-[0.14em] text-[#5f6b82]">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row) => {
              const key = rowKey(row);
              const isSelected = selectedKey === key;
              return (
                <tr
                  key={key}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={`${onRowClick ? "cursor-pointer hover:bg-[#171c27]" : ""} ${isSelected ? "bg-[#ff6a00]/12" : ""}`}
                >
                  {columns.map((col) => (
                    <td key={col.key} className="px-3 py-2 align-top text-[#e8ecf4]">
                      {col.render(row)}
                    </td>
                  ))}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}

import { useEffect, useRef } from 'react';
import Chart from 'chart.js/auto';

interface TimelinePoint {
  bucket: string;
  normal: number;
  suspicious: number;
}

interface ProtocolPoint {
  protocol: string;
  count: number;
}

export function ActivityTimelineChart({ data }: { data: TimelinePoint[] }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (chartRef.current) {
      chartRef.current.destroy();
    }

    const labels = data.map((d) => d.bucket);
    const normalData = data.map((d) => d.normal);
    const suspiciousData = data.map((d) => d.suspicious);

    chartRef.current = new Chart(canvas, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Normal Traffic',
            data: normalData,
            backgroundColor: 'rgba(16, 185, 129, 0.72)',
            borderColor: '#10B981',
            borderWidth: 1,
            borderRadius: 4,
          },
          {
            label: 'Suspicious Traffic',
            data: suspiciousData,
            backgroundColor: 'rgba(249, 115, 22, 0.82)',
            borderColor: '#F97316',
            borderWidth: 1,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 200 },
        plugins: {
          legend: {
            labels: {
              color: '#cbd5e1',
              font: { family: "'DM Sans', sans-serif", size: 12 },
              boxWidth: 12,
              boxHeight: 12,
            },
          },
          tooltip: {
            backgroundColor: '#0B162C',
            borderColor: '#1E3A6E',
            borderWidth: 1,
            titleColor: '#F8FAFC',
            bodyColor: '#CBD5E1',
          },
        },
        scales: {
          x: {
            grid: { color: 'rgba(30, 58, 110, 0.25)' },
            ticks: {
              color: '#94a3b8',
              font: { family: "'JetBrains Mono', monospace", size: 11 },
            },
          },
          y: {
            beginAtZero: true,
            grid: { color: 'rgba(30, 58, 110, 0.25)' },
            ticks: {
              color: '#94a3b8',
              precision: 0,
              font: { family: "'JetBrains Mono', monospace", size: 11 },
            },
          },
        },
      },
    });

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [data]);

  return (
    <div className="h-64 w-full">
      <canvas ref={canvasRef} aria-label="Normal versus suspicious network traffic chart" />
    </div>
  );
}

export function ProtocolChart({ data }: { data: ProtocolPoint[] }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (chartRef.current) {
      chartRef.current.destroy();
    }

    const palette: Record<string, string> = {
      TCP: '#3B82F6',
      UDP: '#0EA5E9',
      ICMP: '#F59E0B',
    };

    chartRef.current = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: data.map((d) => d.protocol),
        datasets: [
          {
            data: data.map((d) => d.count),
            backgroundColor: data.map((d) => palette[d.protocol] ?? '#64748B'),
            borderColor: '#0B162C',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        animation: { duration: 200 },
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: '#cbd5e1',
              padding: 16,
              font: { family: "'DM Sans', sans-serif", size: 12 },
            },
          },
          tooltip: {
            backgroundColor: '#0B162C',
            borderColor: '#1E3A6E',
            borderWidth: 1,
            titleColor: '#F8FAFC',
            bodyColor: '#CBD5E1',
          },
        },
      },
    });

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [data]);

  return (
    <div className="h-64 w-full">
      <canvas ref={canvasRef} aria-label="Network traffic protocol distribution chart" />
    </div>
  );
}

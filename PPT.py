from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
import matplotlib.pyplot as plt
import networkx as nx
import io
from PIL import Image, ImageDraw

def create_diagrams():
    # Diagram 1: System Architecture
    plt.figure(figsize=(10, 5))
    layers = ["GUI (Tkinter)", "Serial Monitor", "AI Engine", "Network Analyzer", "Data Storage"]
    colors = ['#3498db', '#2ecc71', '#e74c3c', '#f39c12', '#9b59b6']
    plt.barh(range(len(layers)), [1]*len(layers), color=colors)
    plt.yticks(range(len(layers)), layers, fontsize=10)
    plt.title("System Architecture", fontsize=14)
    plt.axis('off')
    plt.savefig("system_architecture.png", bbox_inches='tight')
    plt.close()

    # Diagram 2: Technical Flowchart
    G = nx.DiGraph()
    G.add_edges_from([
        ("Serial Data", "Data Parser"),
        ("Data Parser", "Visualization"),
        ("Visualization", "AI Analysis"),
        ("AI Analysis", "Network Check"),
        ("Network Check", "Report Generator")
    ])
    pos = nx.spring_layout(G)
    plt.figure(figsize=(10, 6))
    nx.draw(G, pos, with_labels=True, node_size=3000, node_color='skyblue', font_size=10)
    plt.title("Technical Workflow", fontsize=14)
    plt.savefig("technical_flow.png", bbox_inches='tight')
    plt.close()

    # Diagram 3: Network Analysis Process
    steps = ["Packet Capture", "Protocol Analysis", "Threat Detection", "AI Insights"]
    img = Image.new('RGB', (800, 400), color='white')
    draw = ImageDraw.Draw(img)
    for i, step in enumerate(steps):
        draw.rectangle([100 + i*150, 150, 200 + i*150, 250], outline='blue', width=2)
        draw.text((150 + i*150, 270), step, fill='black', anchor='ms')
        if i < len(steps)-1:
            draw.line([200 + i*150, 200, 250 + i*150, 200], fill='blue', width=2)
            draw.polygon([250 + i*150, 200, 240 + i*150, 190, 240 + i*150, 210], fill='blue')
    img.save("network_analysis.png")

    # Diagram 4: AI Troubleshooting Workflow
    plt.figure(figsize=(8, 4))
    plt.text(0.5, 0.5, "Error Log → AI Model → Diagnosis → Solution", 
             ha='center', va='center', fontsize=12, bbox=dict(facecolor='lightyellow', alpha=0.5))
    plt.axis('off')
    plt.savefig("ai_workflow.png", bbox_inches='tight')
    plt.close()

def create_presentation():
    prs = Presentation()
    
    # Slide 1: Title Slide
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    title = slide.shapes.title
    subtitle = slide.placeholders[1]
    title.text = "Enhanced Serial Monitor with AI"
    subtitle.text = "Advanced Debugging & Network Analysis"

    # Slide 2: System Architecture
    slide = prs.slides.add_slide(prs.slide_layouts[5])
    title = slide.shapes.title
    title.text = "System Architecture"
    slide.shapes.add_picture("system_architecture.png", Inches(1), Inches(1.5), width=Inches(8))

    # Slide 3: Technical Flowchart
    slide = prs.slides.add_slide(prs.slide_layouts[5])
    title = slide.shapes.title
    title.text = "Technical Workflow"
    slide.shapes.add_picture("technical_flow.png", Inches(1), Inches(1.5), width=Inches(8))

    # Slide 4: Network Analysis
    slide = prs.slides.add_slide(prs.slide_layouts[5])
    title = slide.shapes.title
    title.text = "Network Analysis Process"
    slide.shapes.add_picture("network_analysis.png", Inches(1), Inches(1.5), width=Inches(8))

    # Slide 5: AI Workflow
    slide = prs.slides.add_slide(prs.slide_layouts[5])
    title = slide.shapes.title
    title.text = "AI Troubleshooting Workflow"
    slide.shapes.add_picture("ai_workflow.png", Inches(1), Inches(1.5), width=Inches(8))

    prs.save("Serial_Monitor_Presentation.pptx")
    print("✅ PPT generated with all diagrams!")

if __name__ == "__main__":
    create_diagrams()
    create_presentation()